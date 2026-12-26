import gzip
import time
from contextlib import ExitStack
from handlers.matching import prepare_matching, evaluate_prepared, selection_items
from collections import Counter
from handlers.rule_contract import CONTRACT_ID, RuleValidationError
from hashlib import sha256
import json
import os
from pathlib import Path
from handlers.component_inventory import utc_now
from handlers.dump_readers import DECODER
from handlers.evidence_normalization import field_state
from handlers.evidence import canonical, digest, file_hash, read_index
from handlers.evidence_selection import (
    create_selection,
    load_selection,
    selected_rows,
    pointer,
)
from handlers.events import config_handler
from handlers.file_handlers import load_configuration, load_sigma_rule, read_rule_bytes
from handlers.matching import report_handler, validate_rule, value_supported
from reporting.dump_report import EventPages, write_summary

ALIASES = {
    "CommandLine": "command_line",
    "ProcessId": "process_id",
    "ParentProcessId": "parent_process_id",
    "ProcessGuid": "process_guid",
    "User": "user",
}


def load_mapping(path):
    if path is None:
        return {
            "schema_version": 1,
            "id": "builtin-dump-v1",
            "logsource": {},
            "fields": {},
        }

    value = DECODER.decode(Path(path).read_text(encoding="utf-8-sig"))

    if (not isinstance(value, dict)) or (
        set(value) != {"schema_version", "id", "logsource", "fields"}
    ):
        raise ValueError(
            "Analysis mapping requires schema_version, id, logsource and fields"
        )

    if (
        (type(value["schema_version"]) is not int)
        or (value["schema_version"] != 1)
        or (not isinstance(value["id"], str))
        or (not value["id"].strip())
    ):
        raise ValueError("Invalid mapping identity/version")

    source = value["logsource"]

    if not isinstance(source, dict) or set(source) - {"product", "service", "category"}:
        raise ValueError("Unsupported logsource mapping keys")

    if any((not isinstance(v, str) or not v.strip() for v in source.values())):
        raise ValueError("Declared logsource values must be nonempty strings")

    if not isinstance(value["fields"], dict):
        raise ValueError("fields must map Sigma names to JSON pointers")

    for key, path_value in value["fields"].items():
        if not isinstance(key, str) or not key.strip() or "|" in key:
            raise ValueError("Mapping keys must be unmodified Sigma field names")

        pointer({}, path_value)

    return value


def required_fields(rule, prepared=None):
    _, references = prepared if prepared is not None else prepare_matching(rule)
    fields = {}

    for block in references:
        for key, expected in selection_items(rule["detection"][block], block):
            parts = key.split("|")
            fields.setdefault(parts[0], []).append(
                {"modifiers": parts[1:], "expected": expected}
            )

    return fields


def bridge_event(row, source_file, mapping, configuration, requirements, decoded=None):
    event, import_mapping = (
        decoded if decoded is not None else (json.loads(row[4]), json.loads(row[7]))
    )
    source = {}
    source_basis = "unknown"
    windows_source = (
        source_file["format"] in {"xml", "evtx"}
        or source_file.get("profile", {}).get("raw_format") == "windows_xml"
    )

    splunk = source_file.get("profile", {}).get("id")
    confirmed = splunk in ("splunk-windows-security-v1", "splunk-sysmon-v1") and event.get("source_profile") == splunk
    if windows_source or confirmed:
        source = config_handler(
            event.get("channel"),
            event.get("provider"),
            configuration,
            event.get("event_id"),
        )
        source_basis = ("Splunk channel, provider and event code" if confirmed else "Windows XML") + " plus snapshotted source configuration"
    else:
        source = {"product": None, "service": None, "category": None}

    conflicts = list(event.get("normalization_conflicts", []))

    for key, value in mapping["logsource"].items():
        observed = source.get(key)

        if observed is not None and observed != value:
            conflicts.append({"field": key, "observed": observed, "declared": value})
        else:
            source[key] = value

    trace, fields, issues = ({}, {}, [])

    for name, existence_modes in requirements.items():
        if name in mapping["fields"]:
            path = mapping["fields"][name]
            basis = "explicit_analysis_mapping"
        elif name == "EventID":
            path, basis = ("/event_id", "canonical_event_id")
        elif name in ALIASES:
            path, basis = ("/" + ALIASES[name], "canonical_import_mapping")
        elif splunk in ("splunk-windows-security-v1", "splunk-sysmon-v1") and name in ("Image", "ParentImage", "ParentUser"):
            path = "/" + {"Image": "image", "ParentImage": "parent_image", "ParentUser": "parent_user"}[name]
            basis = "canonical_import_mapping"
        elif windows_source:
            path, basis = (
                (
                    "/decoded_raw/fields/"
                    if source_file.get("profile", {}).get("raw_format") == "windows_xml"
                    else "/fields/fields/"
                )
                + name.replace("~", "~0").replace("/", "~1"),
                "Windows EventData exact field name",
            )
        else:
            path, basis = (
                "/fields/" + name.replace("~", "~0").replace("/", "~1"),
                "JSON exact field name",
            )

        present, value = pointer(event, path)
        canonical_key = path[1:] if path.count("/") == 1 else None

        if canonical_key in import_mapping and (
            not import_mapping[canonical_key]["present"]
        ):
            present, value = (False, None)

        trace[name] = {
            "path": path,
            "basis": basis,
            "present": present,
            "original_value": value,
            "conversion": "none",
            "state": field_state(present, value),
            "import_trace": import_mapping.get(canonical_key),
        }
        imported = import_mapping.get(canonical_key, {})

        if imported.get("state") in {"conversion_error", "conflict"}:
            trace[name]["state"] = imported["state"]
            issues.append(
                {
                    "field": name,
                    "reason": "Import conversion or source conflict requires review",
                }
            )

        for requirement in existence_modes:
            if not value_supported(
                value, requirement["expected"], requirement["modifiers"], present
            ):
                issues.append(
                    {
                        "field": name,
                        "reason": "Missing or unsupported value for the requested operator",
                        "operator": requirement["modifiers"],
                    }
                )

        converted = value

        if type(value) is int and all(
            not (set(req["modifiers"]) & {"gt", "gte", "lt", "lte"})
            for req in existence_modes
        ):
            converted = str(value)
            trace[name]["conversion"] = "integer_to_decimal_string"

        if present:
            fields[name] = converted

    result = {
        "record_id": str(row[0]),
        "computer": event.get("host"),
        "channel": event.get("channel"),
        "provider": event.get("provider"),
        "system_time": event.get("time_utc"),
        "source": source,
        "data_fields": {k: v for k, v in fields.items() if k != "EventID"},
    }

    if "EventID" in fields:
        result["event_id"] = fields["EventID"]

    return (
        result,
        {
            "source": source,
            "source_basis": source_basis,
            "declared_logsource": mapping["logsource"],
            "source_conflicts": conflicts,
            "fields": trace,
            "field_issues": issues,
        },
    )


def evaluate_row(
    row,
    source_file,
    rule,
    mapping,
    configuration,
    requirements,
    *,
    bridged=None,
    decoded=None,
    prepared=None,
):
    item, compatibility = bridged or bridge_event(
        row, source_file, mapping, configuration, requirements
    )
    required_source = {
        key: value for key, value in rule["logsource"].items() if key != "definition"
    }
    unknown = [key for key in required_source if item["source"].get(key) is None]
    mismatch = [
        key
        for key, value in required_source.items()
        if item["source"].get(key) is not None and item["source"][key] != value
    ]
    evaluation = None

    if compatibility["source_conflicts"]:
        status, reason = (
            "insufficient_data",
            "Declared logsource or extracted fields conflict with source evidence",
        )
    elif mismatch:
        status, reason = (
            "not_applicable",
            "Known logsource values do not match this rule",
        )
        evaluation = (
            evaluate_prepared([item], rule, prepared)
            if prepared is not None
            else report_handler([item], rule)
        )[0]
    elif unknown:
        status, reason = (
            "insufficient_data",
            "Logsource is unknown; provide a reviewed analysis mapping",
        )
    else:
        evaluation = (
            evaluate_prepared([item], rule, prepared)
            if prepared is not None
            else report_handler([item], rule)
        )[0]

        if compatibility["field_issues"] or evaluation["Selection"] is None:
            status, reason = (
                "insufficient_data",
                "Some referenced fields cannot be fully evaluated; engine result is provisional",
            )
        else:
            status = "match" if evaluation["Selection"] else "no_match"
            reason = evaluation["Selection Reason"]

    if evaluation is not None:
        evaluation["Evidence Chain"]["source"].update(
            file_id=row[2],
            ordinal=row[3],
            sha256=source_file["sha256"],
            locator=json.loads(row[6]),
        )
        evaluation["Evidence Chain"]["mapping"] = compatibility["fields"]
        evaluation["Evidence Chain"]["decision"] = status
        evaluation["Evidence Chain"]["reason"] = reason
    compatibility.update(unknown_logsource=unknown, mismatched_logsource=mismatch)

    return {
        "row_id": row[0],
        "event_id": row[1],
        "status": status,
        "reason": reason,
        "compatibility": compatibility,
        "engine_evaluation": evaluation,
        "engine_result_provisional": status == "insufficient_data"
        and evaluation is not None,
        "event": decoded[0] if decoded else json.loads(row[4]),
        "raw": row[5],
        "locator": json.loads(row[6]),
        "import_mapping": decoded[1] if decoded else json.loads(row[7]),
        "import_warnings": json.loads(row[8]),
        "source": {
            "file_id": row[2],
            "ordinal": row[3],
            "name": source_file["name"],
            "sha256": source_file["sha256"],
            "stored": source_file["stored"],
            "profile": source_file.get("profile"),
            "profile_sha256": source_file.get("profile_sha256"),
        },
    }


class Readiness:
    def __init__(self, requirements, rule):
        self.fields = {name: Counter() for name in requirements}
        self.sources = Counter()
        self.total = self.eligible = 0
        self.required = {
            k: v for k, v in rule["logsource"].items() if k != "definition"
        }

    def observe(self, item, compatibility):
        self.total += 1
        required = self.required
        if compatibility["source_conflicts"]:
            source_state = "conflict"
        elif any(
            item["source"].get(k) is not None and item["source"][k] != v
            for k, v in required.items()
        ):
            source_state = "not_applicable"
        elif any(item["source"].get(k) is None for k in required):
            source_state = "unknown"
        else:
            source_state = "compatible"

        self.sources[source_state] += 1

        for name, trace in compatibility["fields"].items():
            self.fields[name][trace["state"]] += 1

        if source_state == "compatible" and not compatibility["field_issues"]:
            self.eligible += 1

    def summary(self, saved):
        total, eligible = self.total, self.eligible
        sources, fields = self.sources, self.fields
        return {
            "status": (
                "passed"
                if total
                and eligible == total
                and saved["dataset_status"] in {"passed", "passed_with_warnings"}
                else "needs_verification"
            ),
            "events": total,
            "fully_evaluable": eligible,
            "source_states": dict(sources),
            "fields": {name: dict(states) for name, states in fields.items()},
            "scope": "Suitability for this rule only; no matching executed during preflight",
            "dataset_status": saved["dataset_status"],
        }


def summary_reason(result, *, preflight=False):
    ready = result.get("readiness", {})
    counts = result.get("counts", {})
    parts = []
    if preflight:
        parts.append(
            f"Preflight only: {ready.get('fully_evaluable', 0)} of {ready.get('events', 0)} events fully evaluable; matching was not executed."
        )
    elif not sum(counts.values()):
        parts.append("No event decisions were produced.")
    else:
        parts.append(
            f"MATCH: {counts.get('match', 0)}; NO MATCH: {counts.get('no_match', 0)}; INSUFFICIENT DATA: {counts.get('insufficient_data', 0)}."
        )
        if counts.get("insufficient_data"):
            parts.append(
                "Some events could not be fully evaluated; this is not a confirmed negative result."
            )
    for field, states in ready.get("fields", {}).items():
        for state, count in states.items():
            if state not in {"value", "empty", "multivalue"} and count:
                parts.append(f"{field}: {state} in {count} event(s).")
    for state, count in ready.get("source_states", {}).items():
        if state != "compatible" and count:
            parts.append(f"Source suitability: {state} in {count} event(s).")
    if ready.get("dataset_status") not in {None, "passed", "passed_with_warnings"}:
        parts.append(
            f"Input dataset status: {ready['dataset_status']}; source coverage remains limited."
        )
    if not preflight and result.get("report_level", "full") != "full":
        parts.append(
            "Use dump explain with the analysis directory, rule number and original row ID for complete evidence."
        )
    elif not preflight:
        parts.append(
            "See evidence pages for individual field checks and condition explanations."
        )
    return " ".join(parts)


class CompressedDecisions:
    def __init__(self, path):
        self.path = path
        self.blocks = []
        self.member = None
        self.count = 0

    def __enter__(self):
        self.data = self.path.open("xb")
        return self

    def append(self, record):
        if self.count % 1000 == 0:
            if self.member is not None:
                self.member.close()
            self.blocks.append([record["row_id"], self.data.tell()])
            self.member = gzip.GzipFile(
                filename="", fileobj=self.data, mode="wb", compresslevel=1, mtime=0
            )
        if self.member is None:
            raise RuntimeError("Decision stream was not initialized")
        self.member.write((canonical(record) + "\n").encode("utf-8"))
        self.count += 1

    def __exit__(self, *args):
        try:
            if self.member is not None:
                self.member.close()
            else:
                self.data.write(gzip.compress(b"", mtime=0))
        finally:
            self.data.close()


class RuleStream:
    def __init__(self, path, output, level, preflight):
        self.output = output
        self.path = path
        self.level = level
        self.preflight = preflight
        self.counts = Counter()
        self.result = {
            "path": str(path),
            "directory": output.name,
            "status": "running",
            "counts": {},
            "pages": [],
            "rule_contract": CONTRACT_ID,
            "report_level": level,
        }

    def open(self, stack):
        rule_path, output, result = self.path, self.output, self.result
        output.mkdir()
        rule, snapshot = load_sigma_rule(rule_path, with_snapshot=True)
        result["rule"] = snapshot
        rule_bytes = read_rule_bytes(rule_path)

        if sha256(rule_bytes).hexdigest() != snapshot["sha256"]:
            raise ValueError("Rule changed during snapshot")

        (output / "rule.yaml").write_bytes(rule_bytes)
        validate_rule(rule)

        if set(rule["logsource"]) - {"product", "service", "category", "definition"}:
            raise ValueError("Unsupported logsource keys")

        if any((not isinstance(v, str) for v in rule["logsource"].values())):
            raise ValueError("Logsource values must be strings")

        self.prepared = prepare_matching(rule)
        requirements = required_fields(rule, self.prepared)
        result["required_fields"] = sorted(requirements)

        self.rule = rule
        self.requirements = requirements
        self.bridge_key = canonical([rule["logsource"], list(requirements.items())])
        self.ready = Readiness(requirements, rule)
        if not self.preflight:
            self.pages = stack.enter_context(EventPages(output))
            result["pages"] = self.pages.names
            if self.level == "full":
                self.events = stack.enter_context(
                    (output / "events.jsonl").open("x", encoding="utf-8")
                )
            else:
                self.compressed = stack.enter_context(
                    CompressedDecisions(output / "events.jsonl.gz")
                )
                result["blocks"] = self.compressed.blocks

    def observe(self, row, source, mapping, configuration, decoded, cache):
        if self.bridge_key not in cache:
            cache[self.bridge_key] = bridge_event(
                row, source, mapping, configuration, self.requirements, decoded
            )
        item, compatibility = cache[self.bridge_key]
        pair = item, compatibility.copy()
        self.ready.observe(*pair)
        if self.preflight:
            return
        record = evaluate_row(
            row,
            source,
            self.rule,
            mapping,
            configuration,
            self.requirements,
            bridged=pair,
            decoded=decoded,
            prepared=self.prepared,
        )
        if self.level == "full":
            self.events.write(canonical(record) + "\n")
        else:
            self.compressed.append(record)
        if self.level == "full" or (
            self.level == "matches"
            and record["status"] in {"match", "insufficient_data"}
        ):
            self.pages.append(record)
        self.counts[record["status"]] += 1

    def fail(self, exc):
        self.result.update(
            status="error", reason=str(exc), error_type=type(exc).__name__
        )
        if isinstance(exc, RuleValidationError):
            self.result.update(category=exc.category, location=exc.location)

    def finish(self, saved):
        result = self.result
        result["counts"] = dict(self.counts)
        if result["status"] == "running":
            result["readiness"] = self.ready.summary(saved)
            if self.preflight:
                result.update(
                    status=result["readiness"]["status"],
                    scope="preflight_only_no_matching",
                )
            else:
                assessed = self.counts["match"] + self.counts["no_match"]
                result.update(
                    status=(
                        "needs_verification"
                        if not assessed or self.counts["insufficient_data"]
                        else "passed"
                    ),
                    scope="Rule decisions on selected evidence, not test expectations, threat verdicts or SIEM alerts",
                )
            result["reason"] = summary_reason(result, preflight=self.preflight)
        name = "events.jsonl" if self.level == "full" else "events.jsonl.gz"
        if (self.output / name).is_file():
            result.update(events_file=name, events_sha256=file_hash(self.output / name))
        result["html_sha256"] = {
            name: file_hash(self.output / name)
            for name in result["pages"]
            if (self.output / name).is_file()
        }
        (self.output / "report.json").write_text(
            json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
        )


def explain_row(output, rule_number, row_id):
    output = Path(output)
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    if rule_number < 1 or rule_number > len(report["rules"]) or row_id < 1:
        raise ValueError("Choose a valid one-based rule number and positive row ID")
    rule = report["rules"][rule_number - 1]
    if (
        report["status"] not in {"passed", "needs_verification"}
        or rule["status"] not in {"passed", "needs_verification"}
        or report.get("preflight_only")
    ):
        raise ValueError("No completed decisions available for this rule")
    name = rule.get("events_file", "events.jsonl")
    if name not in ("events.jsonl", "events.jsonl.gz"):
        raise ValueError("Invalid evidence filename")
    folder = output / f"rule-{rule_number:04d}"
    path = folder / name
    if (
        folder.is_symlink()
        or path.is_symlink()
        or file_hash(path) != rule["events_sha256"]
    ):
        raise ValueError("Analysis evidence changed")
    with ExitStack() as stack:
        raw = stack.enter_context(path.open("rb"))
        data = raw
        if name.endswith(".gz"):
            from bisect import bisect_right

            blocks = rule.get("blocks", [])
            pos = bisect_right(blocks, row_id, key=lambda block: block[0]) - 1
            if pos >= 0:
                raw.seek(blocks[pos][1])
            data = stack.enter_context(gzip.GzipFile(fileobj=raw, mode="rb"))
        for line in data:
            record = json.loads(line)
            if record["row_id"] == row_id:
                return record
            if record["row_id"] > row_id:
                break
    raise ValueError("Row is outside the saved selection")


def run_group(
    connection,
    selection,
    saved,
    streams,
    mapping,
    configuration,
    progress,
    workload=None,
):
    started = time.monotonic()
    try:
        with ExitStack() as stack:
            active = []
            for stream in streams:
                try:
                    stream.open(stack)
                    active.append(stream)
                except Exception as exc:
                    stream.fail(exc)
            if active:
                active.sort(key=lambda stream: canonical(stream.rule["logsource"]))
                for number, row in enumerate(
                    selected_rows(connection, selection, saved), 1
                ):
                    if workload:
                        workload.check()
                    decoded = json.loads(row[4]), json.loads(row[7])
                    cache = {}
                    for stream in active.copy():
                        try:
                            stream.observe(
                                row,
                                saved["sources"][row[2]],
                                mapping,
                                configuration,
                                decoded,
                                cache,
                            )
                        except Exception as exc:
                            stream.fail(exc)
                            active.remove(stream)
                    if not active:
                        break
                    if progress and (number % 1000 == 0 or number == saved["count"]):
                        rate = number / max(time.monotonic() - started, 0.000001)
                        progress(
                            f"Group: {number}/{saved['count']} events, {rate:.0f} events/s, estimated {(saved['count']-number)/rate:.0f}s remaining"
                        )
    except KeyboardInterrupt:
        for stream in streams:
            if stream.result["status"] == "running":
                stream.result.update(
                    status="interrupted",
                    reason="Analysis interrupted; partial evidence retained",
                )
    except Exception as exc:
        for stream in streams:
            if stream.result["status"] == "running":
                stream.fail(exc)
    for stream in streams:
        stream.finish(saved)


def analyze_dump(
    project,
    dataset,
    output,
    *,
    rule=None,
    rules_dir=None,
    selection=None,
    filters=None,
    mapping_path=None,
    progress=None,
    preflight_only=False,
    report_level="full",
    columns=None,
):
    if report_level not in ("full", "matches", "summary"):
        raise ValueError("Invalid report level")
    if (rule is None) == (rules_dir is None):
        raise ValueError("Choose exactly one rule or rules directory")

    dataset, output = (Path(dataset).resolve(), Path(output).resolve())

    if selection is not None and filters:
        raise ValueError("Saved selection cannot be combined with new filters")

    mapping = load_mapping(mapping_path)
    configuration = load_configuration(
        Path(project) / "config/default.config",
        Path(project) / "config/config.json",
    )

    if rule is not None:
        paths = [Path(rule).resolve()]
    else:
        if rules_dir is None:
            raise ValueError("Rules directory is required")

        folder = Path(rules_dir).resolve()

        if not folder.is_dir() or output == folder or folder in output.parents:
            raise ValueError("Rules directory must exist and output must be outside it")

        paths = []

        def fail_walk(error):
            raise error

        for directory, subdirectories, filenames in os.walk(folder, onerror=fail_walk):
            if any(((Path(directory) / name).is_symlink() for name in subdirectories)):
                raise ValueError("Symlinked rule directories are unsupported")

            for name in filenames:
                path = Path(directory) / name

                if path.suffix.lower() in {".yaml", ".yml"}:
                    if path.is_symlink():
                        raise ValueError("Symlinked rules are unsupported")

                    paths.append(path)

        paths.sort()

    if not paths:
        raise ValueError("No YAML rules found")

    workload = columns.workload if columns else None
    if workload:
        workload.bind(output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {
        "schema_version": 1,
        "status": "error",
        "created_at": utc_now(),
        "rules": [],
        "engine_contract": "totenkahn_sigma_values_v2",
        "preflight_only": preflight_only,
        "report_level": report_level,
        "mapping": mapping,
        "mapping_sha256": digest(canonical(mapping)),
        "source_configuration": configuration,
        "configuration_sha256": digest(canonical(configuration)),
        "limitations": [
            "No Atomic or live collection was executed.",
            "Match is not an external SIEM alert or confirmed threat.",
            "Missing or unsupported referenced values make engine decisions provisional.",
            "Explicit logsource mappings are engineer declarations, not sensor observations.",
        ],
    }
    connection = None

    try:
        if progress:
            progress("Verifying dataset and preparing evidence selection")

        local_selection = output / "selection"

        if selection is None:
            saved = create_selection(dataset, local_selection, filters or {}, columns)
        else:
            saved = load_selection(dataset, selection, workload)
            local_selection.mkdir()
            for name in ("members.jsonl", "selection.json"):
                source = Path(selection) / name
                if workload:
                    workload.before_copy(source.stat().st_size)
                with source.open("rb") as reader, (local_selection / name).open(
                    "xb"
                ) as writer:
                    while chunk := reader.read(1024 * 1024):
                        if workload:
                            workload.check()
                        writer.write(chunk)
            load_selection(dataset, local_selection, workload)

        report["selection"] = saved
        report["rule_batch_size"] = 0
        report["rule_groups"] = []
        report["selection_manifest_sha256"] = file_hash(
            local_selection / "selection.json"
        )
        connection, _ = read_index(dataset)

        offset = 0
        while offset < len(paths):
            if workload:
                workload.check()
            group_size = min(16, max(1, workload.batch // 524288)) if workload else 16
            report["rule_batch_size"] = max(group_size, report["rule_batch_size"])
            streams = [
                RuleStream(path, output / f"rule-{i:04d}", report_level, preflight_only)
                for i, path in enumerate(
                    paths[offset : offset + group_size], offset + 1
                )
            ]
            if progress:
                progress(
                    f"Rules {offset+1}-{offset+len(streams)} of {len(paths)}, {saved['count']} events"
                )
            run_group(
                connection,
                local_selection,
                saved,
                streams,
                mapping,
                configuration,
                progress,
                workload,
            )
            report["rule_groups"].append(len(streams))
            offset += len(streams)
            report["rules"].extend(stream.result for stream in streams)
            if workload:
                workload.check(force=True)
            if any(stream.result["status"] == "interrupted" for stream in streams):
                break

        statuses = {r["status"] for r in report["rules"]}
        report["status"] = (
            "interrupted"
            if "interrupted" in statuses
            else (
                "error"
                if "error" in statuses
                else (
                    "needs_verification"
                    if (
                        ("needs_verification" in statuses)
                        or (
                            saved["dataset_status"]
                            not in {"passed", "passed_with_warnings"}
                        )
                    )
                    else "passed"
                )
            )
        )
        if report["status"] != "interrupted":
            load_selection(dataset, local_selection, workload)
            if workload:
                workload.check(force=True)
    except KeyboardInterrupt:
        report.update(status="interrupted", reason="Analysis interrupted")
    except Exception as exc:
        report.update(status="error", reason=str(exc), error_type=type(exc).__name__)
    finally:
        if connection is not None:
            connection.close()

        if workload:
            report["resources"] = workload.summary()
            if workload.stop:
                report.update(
                    status="needs_verification",
                    coverage="incomplete",
                    reason=str(workload.stop),
                )
        report["finished_at"] = utc_now()
        write_summary(report, output)

    return report


def estimate_analysis(
    project, dataset, rule, rules_dir, mapping_path, level, columns=None
):
    import tempfile
    from handlers.resource_budget import directory_bytes, process_rss

    connection, _ = read_index(Path(dataset).resolve())
    try:
        total = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        ids = [
            row[0]
            for row in connection.execute(
                "SELECT row_id FROM events ORDER BY row_id LIMIT 100"
            )
        ]
    finally:
        connection.close()
    if not ids:
        raise ValueError("No events available for an estimate")
    with tempfile.TemporaryDirectory(prefix="totenkahn-estimate-") as temp:
        output = Path(temp) / "sample"
        report = analyze_dump(
            project,
            dataset,
            output,
            rule=rule,
            rules_dir=rules_dir,
            filters={"rows": ids},
            mapping_path=mapping_path,
            report_level=level,
            columns=columns,
        )
        if columns and columns.workload and columns.workload.stop:
            raise columns.workload.stop
        if report["status"] not in {"passed", "needs_verification"}:
            if report["status"] == "interrupted":
                raise KeyboardInterrupt
            raise ValueError(
                report.get("reason")
                or next(
                    (
                        r.get("reason")
                        for r in report["rules"]
                        if r["status"] == "error"
                    ),
                    "Sample failed",
                )
            )
        size = directory_bytes(output)
        variable = sum(
            p.stat().st_size
            for p in output.rglob("*")
            if p.is_file()
            and (p.name.startswith("events") or p.name == "members.jsonl")
        )
        return {
            "status": "passed",
            "scope": "sample_only",
            "sample_status": report["status"],
            "report_level": level,
            "events": total,
            "sample_events": len(ids),
            "rules": len(report["rules"]),
            "sample_output_bytes": size,
            "estimated_output_bytes": size
            - variable
            + round(variable * total / len(ids)),
            "sample_process_rss_bytes": process_rss(os.getpid()),
            "limitations": [
                "First 100 rows or fewer. Match rate and event sizes may change. Storage estimate excludes the dataset and temporary files.",
                "RSS is a single process reading after sampling. It is not a peak or a memory guarantee. No complete analysis was performed.",
            ],
        }
