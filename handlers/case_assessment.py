from collections import Counter
from datetime import datetime, timedelta
from html import escape
import json
import math
from pathlib import Path
import sqlite3

from handlers.case_store import attachment_paths, case_lock, load_case, verify_case
from handlers.component_inventory import utc_now
from handlers.dump_readers import DECODER
from handlers.evidence import (
    FIELDS,
    canonical,
    digest,
    file_hash,
    parse_time,
    read_index,
)
from handlers.evidence_selection import load_selection, selected_rows
from reporting.dump_report import STYLE
from reporting.html_report import render_value

IDENTITY_FIELDS = {"host", "host_id", "host_domain"}
BAD_STATES = {
    "missing",
    "null",
    "empty",
    "multivalue",
    "unsupported_type",
    "conversion_error",
    "conflict",
}


def text(value):
    return isinstance(value, str) and bool(value.strip())


def scalar(value):
    return type(value) in (str, int) and str(value) != ""


def keys(value, allowed, required, name):
    if (
        not isinstance(value, dict)
        or set(value) - allowed
        or not required <= set(value)
    ):
        raise ValueError(
            f"Invalid {name} keys; required: {', '.join(sorted(required))}"
        )


def validate_contract(value, labels):
    keys(
        value,
        {"schema_version", "author", "hosts", "collections", "required_fields"},
        {"schema_version", "author", "hosts", "collections"},
        "collection contract",
    )
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or not text(value["author"])
    ):
        raise ValueError("Contract requires schema_version 1 and a nonempty author")
    hosts, collections = value["hosts"], value["collections"]
    if not isinstance(hosts, list) or not hosts or not isinstance(collections, list):
        raise ValueError("Contract requires hosts and collections arrays")
    declared_labels = {
        c["attachment"]
        for c in collections
        if isinstance(c, dict) and text(c.get("attachment"))
    }
    selector_labels = set(labels) | declared_labels
    identities = set()
    for host in hosts:
        keys(host, {"id", "selectors", "clock"}, {"id", "selectors"}, "host")
        if not text(host["id"]) or host["id"] in identities:
            raise ValueError("Host IDs must be unique nonempty strings")
        identities.add(host["id"])
        if not isinstance(host["selectors"], list) or not host["selectors"]:
            raise ValueError("Host selectors must be a nonempty list")
        for selector in host["selectors"]:
            keys(
                selector,
                {"attachment", "fields", "evidence"},
                {"attachment", "fields", "evidence"},
                "host selector",
            )
            fields = selector["fields"]
            if (
                not text(selector["attachment"])
                or selector["attachment"] not in selector_labels
                or not text(selector["evidence"])
            ):
                raise ValueError(
                    "Host selector requires an attached or declared collection label and evidence description"
                )
            if (
                not isinstance(fields, dict)
                or not fields
                or set(fields) - IDENTITY_FIELDS
            ):
                raise ValueError(
                    "Host selector fields must use host, host_id or host_domain"
                )
            if not all(text(item) for item in fields.values()):
                raise ValueError("Host selector values must be nonempty strings")
        clock = host.get("clock")
        if clock is not None:
            keys(
                clock,
                {"offset_seconds", "uncertainty_seconds", "evidence"},
                {"offset_seconds", "uncertainty_seconds", "evidence"},
                "clock",
            )
            for key in ("offset_seconds", "uncertainty_seconds"):
                number = clock[key]
                if (
                    type(number) not in (int, float)
                    or not math.isfinite(number)
                    or abs(number) > 86400
                ):
                    raise ValueError(
                        "Clock values must be finite seconds within one day"
                    )
            if clock["uncertainty_seconds"] < 0 or not text(clock["evidence"]):
                raise ValueError(
                    "Clock uncertainty must be nonnegative and supported by an evidence description"
                )
    seen = set()
    for collection in collections:
        required = {
            "attachment",
            "source",
            "query",
            "start",
            "end",
            "expected_hosts",
            "export_complete",
            "reported_total",
            "record_limit",
            "errors",
        }
        keys(collection, required, required, "collection")
        label = collection["attachment"]
        if not text(label) or label in seen:
            raise ValueError("Collection labels must be nonempty and unique")
        seen.add(label)
        if not text(collection["source"]) or not text(collection["query"]):
            raise ValueError(
                "Collection source namespace and exact query/selection description are required"
            )
        bounds = [parse_time(collection[k]) for k in ("start", "end")]
        start, end = bounds[0][0], bounds[1][0]
        if (
            start is None
            or end is None
            or any(issue for _, issue in bounds)
            or start > end
        ):
            raise ValueError(
                "Collection bounds require an ordered ISO-8601 interval with timezone"
            )
        expected = collection["expected_hosts"]
        if (
            not isinstance(expected, list)
            or not expected
            or any(h not in identities for h in expected)
            or len(set(expected)) != len(expected)
        ):
            raise ValueError("Expected hosts must be unique declared host IDs")
        if (
            collection["export_complete"] is not None
            and type(collection["export_complete"]) is not bool
        ):
            raise ValueError("export_complete must be true, false or null")
        for key in ("reported_total", "record_limit"):
            number = collection[key]
            if number is not None and (type(number) is not int or number < 0):
                raise ValueError(f"{key} must be a nonnegative integer or null")
        if not isinstance(collection["errors"], list) or not all(
            text(e) for e in collection["errors"]
        ):
            raise ValueError("Collection errors must be an array of nonempty strings")
    required_fields = value.get("required_fields", ["host", "timestamp"])
    if not isinstance(required_fields, list) or any(
        f not in FIELDS for f in required_fields
    ):
        raise ValueError("required_fields must list supported normalized fields")
    return value


def usable(event, mapping, field):
    return (
        scalar(event.get(field))
        and mapping.get(field, {}).get("state") not in BAD_STATES
    )


def resolve_host(event, mapping, label, contract):
    matches = []
    for host in (contract or {}).get("hosts", []):
        selectors = [
            s
            for s in host["selectors"]
            if s["attachment"] == label
            and all(
                usable(event, mapping, field) and event[field] == value
                for field, value in s["fields"].items()
            )
        ]
        if selectors:
            matches.append({"host_id": host["id"], "selectors": selectors})
    return {
        "status": (
            "resolved_by_declaration"
            if len(matches) == 1
            else "ambiguous" if matches else "unresolved"
        ),
        "host_id": matches[0]["host_id"] if len(matches) == 1 else None,
        "matches": matches,
        "observed": {key: event.get(key) for key in sorted(IDENTITY_FIELDS)},
        "basis": "Exact, attachment-scoped operator selectors; no DNS shortening, IP guessing or case folding",
    }


def event_time(event, host):
    observed, issue = parse_time(event.get("time_utc"))
    clock = host.get("clock") if host else None
    result = {
        "observed_utc": observed,
        "status": "unknown_time" if issue else "clock_unverified",
        "earliest_utc": None,
        "latest_utc": None,
        "clock": clock,
    }
    if observed and clock:
        moment = datetime.fromisoformat(observed) - timedelta(
            seconds=clock["offset_seconds"]
        )
        spread = timedelta(seconds=clock["uncertainty_seconds"])
        result.update(
            status="bounded_by_declaration",
            earliest_utc=(moment - spread).isoformat(timespec="microseconds"),
            latest_utc=(moment + spread).isoformat(timespec="microseconds"),
        )
    return result


def process_identity(event, mapping, host_id, source):
    stable = next(
        (f for f in ("process_entity_id", "process_guid") if usable(event, mapping, f)),
        None,
    )
    if host_id and source and stable:
        return {
            "status": "source_scoped_identifier",
            "key": [source, host_id, stable, event[stable]],
            "basis": "Source-supplied process identifier; not a causal relationship",
        }
    return {
        "status": "unresolved",
        "key": None,
        "observed_pid": event.get("process_id"),
        "basis": "PID alone is reusable and is never used to merge processes",
    }


def duplicate_summary(index, column, kind):
    groups = index.execute(
        f"SELECT {column}, COUNT(*), COUNT(DISTINCT content_key) FROM records WHERE {column} IS NOT NULL GROUP BY {column} HAVING COUNT(*) > 1"
    )
    result = {
        "kind": kind,
        "groups": 0,
        "additional_occurrences": 0,
        "conflicting_content_groups": 0,
        "samples": [],
    }
    for key, count, variants in groups:
        result["groups"] += 1
        result["additional_occurrences"] += count - 1
        result["conflicting_content_groups"] += int(variants > 1)
        if len(result["samples"]) < 20:
            references = [
                json.loads(r[0])
                for r in index.execute(
                    f"SELECT reference FROM records WHERE {column}=? ORDER BY ordinal LIMIT 20",
                    (key,),
                )
            ]
            result["samples"].append(
                {
                    "key": key,
                    "occurrences": count,
                    "content_variants": variants,
                    "references": references,
                }
            )
    result["sample_limit"] = 20
    return result


def write_reports(output, report):
    report["artifacts"] = {
        name: {
            "sha256": file_hash(output / name),
            "size": (output / name).stat().st_size,
        }
        for name in ("case-snapshot.json", "contract.json", "records.jsonl")
        if (output / name).is_file()
    }
    (output / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    body = "<h1>Multi-host evidence assessment</h1><p>Integrity, identity, coverage and clock assumptions. This is not a detection or causality verdict.</p>"
    body += '<p><a href="records.jsonl">Complete record evidence (JSONL)</a> | <a href="report.json">Complete report (JSON)</a></p>'
    pages = []
    batch = []

    def write_page(items, number):
        name = f"records-{number:04d}.html"
        content = '<p><a href="report.html">Assessment summary</a></p>'
        for item in items:
            ref = item["reference"]
            content += f'<article id="record-{ref["record_number"]}"><h2>{escape(ref["attachment"])} / row {ref["row"]}</h2>'
            content += "<p>Source and locator → field mapping → declared host identity → clock bounds → review issues. This chain describes evidence, not causality.</p>"
            for field in (
                "reference",
                "host_identity",
                "time",
                "process_identity",
                "user",
                "issues",
            ):
                content += (
                    "<h3>"
                    + escape(field.replace("_", " ").title())
                    + "</h3>"
                    + render_value(item[field])
                )
            content += "<details><summary>Original normalized fields, mapping and import warnings</summary>"
            content += (
                render_value(
                    {key: item[key] for key in ("event", "mapping", "warnings")}
                )
                + "</details></article>"
            )
        (output / name).write_text(
            '<!doctype html><meta charset="utf-8"><title>Record evidence</title><style>'
            + STYLE
            + "</style>"
            + content,
            encoding="utf-8",
        )
        pages.append(name)

    if (output / "records.jsonl").is_file():
        with (output / "records.jsonl").open(encoding="utf-8") as stream:
            for line in stream:
                batch.append(json.loads(line))
                if len(batch) == 100:
                    write_page(batch, len(pages) + 1)
                    batch = []
        if batch:
            write_page(batch, len(pages) + 1)
    body += (
        "<h2>Record evidence pages</h2><p>"
        + " | ".join(
            '<a href="' + page + '">' + str(i) + "</a>"
            for i, page in enumerate(pages, 1)
        )
        + "</p>"
    )
    body += render_value(report)
    (output / "report.html").write_text(
        '<!doctype html><meta charset="utf-8"><title>Evidence assessment</title><style>'
        + STYLE
        + "</style>"
        + body,
        encoding="utf-8",
    )


def assess_case(root, output, contract=None, progress=None):
    root, output = Path(root).resolve(), Path(output).resolve()
    if output.is_relative_to(root) or root.is_relative_to(output):
        raise ValueError("Assessment output must be separate from the case")
    contract_value = (
        DECODER.decode(Path(contract).read_text(encoding="utf-8-sig"))
        if contract
        else None
    )
    with case_lock(root):
        verification = verify_case(root)
        case = load_case(root)
        if contract_value is not None:
            validate_contract(contract_value, {a["label"] for a in case["attachments"]})
        output.mkdir(parents=True, exist_ok=False)
        snapshot = (root / "case.json").read_bytes()
        (output / "case-snapshot.json").write_bytes(snapshot)
        if contract_value is not None:
            (output / "contract.json").write_text(
                canonical(contract_value), encoding="utf-8"
            )
        report = {
            "schema_version": 1,
            "status": "error",
            "case_id": case["case_id"],
            "created_at": utc_now(),
            "scope": "Assessment of supplied evidence against operator declarations; not proof of complete collection, detection or causality",
            "case_sha256": file_hash(root / "case.json"),
            "contract_provided": contract_value is not None,
            "counts": {
                "records": 0,
                "unresolved_host": 0,
                "ambiguous_host": 0,
                "unknown_time": 0,
                "unverified_clock": 0,
                "mapping_issues": 0,
                "outside_window": 0,
            },
            "collections": [],
            "hosts": [],
            "duplicates": [],
            "identity_conflicts": [],
            "issues": [],
            "duplicate_policy": "Retain every occurrence. Duplicate candidates do not prove the same activity. Counts are occurrences, not distinct actions.",
            "limitations": verification["limitations"],
        }
        hosts = {h["id"]: h for h in (contract_value or {}).get("hosts", [])}
        collections = {
            c["attachment"]: c for c in (contract_value or {}).get("collections", [])
        }
        host_counts = Counter()
        stable_host_ids = {}
        index = sqlite3.connect(output / "assessment.sqlite")
        try:
            index.execute(
                "CREATE TABLE records(ordinal INTEGER PRIMARY KEY, source_key TEXT, content_key TEXT, native_key TEXT, reference TEXT)"
            )
            with (output / "records.jsonl").open("w", encoding="utf-8") as records:
                for attachment in case["attachments"]:
                    label = attachment["label"]
                    if progress:
                        progress("Assessing evidence: " + label)
                    declaration = collections.get(label)
                    dataset, selection = attachment_paths(root, attachment)
                    saved = load_selection(dataset, selection)
                    connection, manifest = read_index(dataset)
                    summary = {
                        "attachment": label,
                        "attachment_id": attachment["id"],
                        "records": 0,
                        "observed_hosts": [],
                        "missing_hosts": [],
                        "issues": [],
                        "dataset_counts": manifest["counts"],
                        "selection_filters": saved.get("filters", {}),
                        "declaration": declaration,
                        "mapping_profiles": [],
                        "status": "needs_verification",
                    }
                    profiles = {
                        canonical(s.get("profile")) for s in saved["sources"].values()
                    }
                    summary["mapping_profiles"] = [
                        json.loads(p) for p in sorted(profiles)
                    ]
                    observed_hosts = set()
                    required = (contract_value or {}).get(
                        "required_fields", ["host", "timestamp"]
                    )
                    try:
                        for row in selected_rows(connection, selection, saved):
                            event, mapping = json.loads(row[4]), json.loads(row[7])
                            reference = {
                                "record_number": report["counts"]["records"] + 1,
                                "attachment": label,
                                "attachment_id": attachment["id"],
                                "row": row[0],
                                "event_id": row[1],
                                "file_id": row[2],
                                "ordinal": row[3],
                                "locator": json.loads(row[6]),
                            }
                            source = saved["sources"][row[2]]
                            reference["source_sha256"] = source["sha256"]
                            identity = resolve_host(
                                event, mapping, label, contract_value
                            )
                            host_id = identity["host_id"]
                            if host_id:
                                observed_hosts.add(host_id)
                                host_counts[host_id] += 1
                                if usable(event, mapping, "host_id"):
                                    namespace = (
                                        declaration["source"] if declaration else label
                                    )
                                    stable_host_ids.setdefault(
                                        (namespace, host_id), set()
                                    ).add(str(event["host_id"]))
                            else:
                                report["counts"][
                                    (
                                        "ambiguous_host"
                                        if identity["status"] == "ambiguous"
                                        else "unresolved_host"
                                    )
                                ] += 1
                            timing = event_time(event, hosts.get(host_id))
                            if timing["status"] != "bounded_by_declaration":
                                report["counts"][
                                    (
                                        "unknown_time"
                                        if timing["status"] == "unknown_time"
                                        else "unverified_clock"
                                    )
                                ] += 1
                            issues = [
                                "unusable_field:" + field
                                for field in required
                                if not usable(event, mapping, field)
                            ]
                            issues.extend(
                                "mapping_conflict:" + field
                                for field, trace in mapping.items()
                                if trace.get("state") == "conflict"
                            )
                            report["counts"]["mapping_issues"] += int(bool(issues))
                            if declaration and timing["observed_utc"]:
                                start, end = (
                                    parse_time(declaration[k])[0]
                                    for k in ("start", "end")
                                )
                                if not start <= timing["observed_utc"] <= end:
                                    issues.append("outside_declared_export_window")
                                    report["counts"]["outside_window"] += 1
                            namespace = declaration["source"] if declaration else None
                            native = event.get("native_record_id")
                            metadata = event.get("source_metadata", {})
                            stream = metadata.get("_index") or event.get("channel")
                            native_key = (
                                canonical(
                                    [
                                        namespace,
                                        host_id,
                                        stream,
                                        event.get("provider"),
                                        native,
                                    ]
                                )
                                if (
                                    namespace
                                    and host_id
                                    and scalar(stream)
                                    and usable(event, mapping, "native_record_id")
                                )
                                else None
                            )
                            process = process_identity(
                                event, mapping, host_id, namespace
                            )
                            record = {
                                "reference": reference,
                                "host_identity": identity,
                                "time": timing,
                                "process_identity": process,
                                "user": {
                                    "name": event.get("user"),
                                    "domain": event.get("user_domain")
                                    or event.get("actor_domain"),
                                    "id": event.get("user_id")
                                    or event.get("actor_sid"),
                                    "scope": "Observed fields; usernames are not merged across hosts or domains",
                                },
                                "mapping": mapping,
                                "warnings": json.loads(row[8]),
                                "issues": issues,
                                "event": event,
                                "native_identity_key": native_key,
                            }
                            records.write(canonical(record) + "\n")
                            report["counts"]["records"] += 1
                            summary["records"] += 1
                            index.execute(
                                "INSERT INTO records VALUES(?,?,?,?,?)",
                                (
                                    report["counts"]["records"],
                                    canonical([source["sha256"], row[3]]),
                                    digest(row[5]),
                                    native_key,
                                    canonical(reference),
                                ),
                            )
                            if report["counts"]["records"] % 1000 == 0:
                                index.commit()
                    finally:
                        connection.close()
                    summary["observed_hosts"] = sorted(observed_hosts)
                    if declaration is None:
                        summary["issues"].append("collection_declaration_missing")
                    else:
                        expected = set(declaration["expected_hosts"])
                        summary["missing_hosts"] = sorted(expected - observed_hosts)
                        if summary["missing_hosts"]:
                            summary["issues"].append("expected_hosts_missing")
                        if observed_hosts - expected:
                            summary["issues"].append("unexpected_hosts_present")
                        if declaration["export_complete"] is not True:
                            summary["issues"].append("export_completeness_unverified")
                        if declaration["errors"]:
                            summary["issues"].append("source_reported_errors")
                        total = declaration["reported_total"]
                        if total is None:
                            summary["issues"].append("source_total_unknown")
                        elif total != manifest["counts"]["read"]:
                            summary["issues"].append(
                                "source_total_differs_from_imported_count"
                            )
                        limit = declaration["record_limit"]
                        if limit is not None and manifest["counts"]["read"] >= limit:
                            summary["issues"].append("record_limit_reached")
                    if manifest["counts"]["rejected"]:
                        summary["issues"].append("rejected_input_records")
                    if manifest["status"] not in {"passed", "passed_with_warnings"}:
                        summary["issues"].append("import_not_complete")
                    if (
                        summary["records"] != manifest["counts"]["accepted"]
                        or summary["selection_filters"]
                    ):
                        summary["issues"].append("selected_subset_not_full_dataset")
                    if not summary["records"]:
                        summary["issues"].append("empty_evidence")
                    summary["status"] = (
                        "needs_verification"
                        if summary["issues"]
                        else "declaration_consistent"
                    )
                    report["collections"].append(summary)
            index.commit()
            for column, kind in (
                ("source_key", "repeated_source_occurrence"),
                ("content_key", "identical_raw_content"),
                ("native_key", "repeated_scoped_native_id"),
            ):
                report["duplicates"].append(duplicate_summary(index, column, kind))
            actual_labels = {a["label"] for a in case["attachments"]}
            for label in sorted(set(collections) - actual_labels):
                declaration = collections[label]
                report["collections"].append(
                    {
                        "attachment": label,
                        "attachment_id": None,
                        "records": 0,
                        "observed_hosts": [],
                        "missing_hosts": declaration["expected_hosts"],
                        "issues": ["attachment_missing"],
                        "dataset_counts": None,
                        "selection_filters": None,
                        "declaration": declaration,
                        "mapping_profiles": [],
                        "status": "needs_verification",
                    }
                )
            report["hosts"] = [
                {
                    "host_id": key,
                    "records": host_counts[key],
                    "status": "observed" if host_counts[key] else "missing",
                    "declaration": host,
                }
                for key, host in hosts.items()
            ]
            report["identity_conflicts"] = [
                {
                    "source": key[0],
                    "host_id": key[1],
                    "observed_stable_ids": sorted(values),
                    "reason": "Multiple source host IDs mapped to one declared host; review cloning, reimaging or selectors",
                }
                for key, values in sorted(stable_host_ids.items())
                if len(values) > 1
            ]
            reverse_ids = {}
            for (namespace, host_id), values in stable_host_ids.items():
                for stable_id in values:
                    reverse_ids.setdefault((namespace, stable_id), set()).add(host_id)
            report["identity_conflicts"].extend(
                {
                    "source": key[0],
                    "observed_stable_id": key[1],
                    "declared_hosts": sorted(values),
                    "reason": "One source host ID maps to multiple declared hosts; review aliases or cloned IDs",
                }
                for key, values in sorted(reverse_ids.items())
                if len(values) > 1
            )
            if report["identity_conflicts"]:
                report["issues"].append("conflicting_host_identity_declarations")
            if not contract_value:
                report["issues"].append("collection_contract_missing")
            if any(not count for count in (host_counts[key] for key in hosts)):
                report["issues"].append("declared_hosts_missing")
            if len([v for v in host_counts.values() if v]) < 2:
                report["issues"].append("fewer_than_two_resolved_hosts")
            if any(report["counts"][k] for k in report["counts"] if k != "records"):
                report["issues"].append("record_identity_time_or_mapping_needs_review")
            if any(c["issues"] for c in report["collections"]):
                report["issues"].append("collection_coverage_needs_review")
            if any(d["groups"] for d in report["duplicates"]):
                report["issues"].append(
                    "duplicate_candidates_require_review_no_records_removed"
                )
            verify_case(root)
            if snapshot != (root / "case.json").read_bytes():
                raise ValueError("Case changed during assessment")
            report["status"] = (
                "needs_verification"
                if report["issues"] or report["limitations"]
                else "passed"
            )
        except KeyboardInterrupt:
            report.update(
                status="interrupted",
                reason="Assessment interrupted; retained records are incomplete",
            )
        except Exception as exc:
            report.update(
                status="error", reason=str(exc), error_type=type(exc).__name__
            )
        finally:
            index.close()
            report["finished_at"] = utc_now()
            write_reports(output, report)
    return report
