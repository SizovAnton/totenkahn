from collections import defaultdict
from contextlib import closing
from datetime import datetime
from html import escape
from itertools import combinations
import json
import math
from pathlib import Path
import re
import sqlite3

from handlers.case_assessment import assess_case, keys
from handlers.case_store import case_lock, verify_case
from handlers.component_inventory import utc_now
from handlers.dump_readers import DECODER
from handlers.evidence import canonical, file_hash
from handlers.evidence_selection import pointer
from handlers.hunt_definition import evaluate, validate_expression
from reporting.dump_report import STYLE
from reporting.html_report import render_value

CONTRACT = "totenkahn-scenario-v1"
LIMITS = {"records": 10000, "search_nodes": 100000, "matches": 100}


def name(value):
    return (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value) is not None
    )


def validate_scenario(value):
    keys(
        value,
        {
            "schema_version",
            "name",
            "description",
            "steps",
            "join",
            "order",
            "max_span_seconds",
        },
        {
            "schema_version",
            "name",
            "description",
            "steps",
            "join",
            "order",
            "max_span_seconds",
        },
        "scenario",
    )
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or not name(value["name"])
    ):
        raise ValueError("Scenario requires schema_version 1 and a safe name")
    if not isinstance(value["description"], str) or not value["description"].strip():
        raise ValueError("A scenario description is required")
    if value["order"] not in ("ordered", "unordered"):
        raise ValueError("order must be ordered or unordered")
    span = value["max_span_seconds"]
    if (
        type(span) not in (int, float)
        or not math.isfinite(span)
        or not 0 < span <= 86400
    ):
        raise ValueError("max_span_seconds must be finite and in (0, 86400]")
    steps = value["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= 8:
        raise ValueError("Scenario requires 1..8 steps")
    seen = set()
    for step in steps:
        keys(
            step,
            {"id", "where", "min_count", "attachments"},
            {"id", "where", "min_count"},
            "scenario step",
        )
        if not name(step["id"]) or step["id"] in seen:
            raise ValueError("Step IDs must be unique safe names")
        seen.add(step["id"])
        if type(step["min_count"]) is not int or not 1 <= step["min_count"] <= 20:
            raise ValueError(
                "Step min_count must be 1..20; each occurrence is used at most once"
            )
        if "attachments" in step and (
            not isinstance(step["attachments"], list)
            or not step["attachments"]
            or any(not isinstance(a, str) or not a.strip() for a in step["attachments"])
            or len(set(step["attachments"])) != len(step["attachments"])
        ):
            raise ValueError(
                "attachments must be a nonempty array of unique exact labels"
            )
        validate_expression(step["where"])
    join = value["join"]
    if not isinstance(join, dict):
        raise ValueError("join must be an object")
    if join.get("kind") in ("host", "process"):
        keys(join, {"kind"}, {"kind"}, "join")
    elif join.get("kind") == "explicit":
        keys(
            join,
            {"kind", "fields", "namespace", "evidence"},
            {"kind", "fields", "namespace", "evidence"},
            "explicit join",
        )
        if any(
            not isinstance(join[k], str) or not join[k].strip()
            for k in ("namespace", "evidence")
        ):
            raise ValueError("Explicit joins require a namespace and review rationale")
        fields = join["fields"]
        if (
            not isinstance(fields, list)
            or not 1 <= len(fields) <= 4
            or any(not isinstance(p, str) for p in fields)
            or len(set(fields)) != len(fields)
        ):
            raise ValueError("Explicit join requires 1..4 unique field paths")
        for path in fields:
            pointer({}, path)
            if path.rsplit("/", 1)[-1].casefold() in {
                "pid",
                "processid",
                "process_id",
                "parentprocessid",
                "parent_process_id",
            }:
                raise ValueError(
                    "PID fields are not supported as scenario identity keys; use a stable process ID"
                )
    else:
        raise ValueError("join.kind must be host, process or explicit")
    return value


def join_identity(record, join):
    host = record["host_identity"]["host_id"]
    if not host:
        return None, "Host identity is unresolved or ambiguous"
    if join["kind"] == "host":
        return ["host", host], "Exact declared host identity"
    if join["kind"] == "process":
        value = record["process_identity"]["key"]
        return (
            (value, "Source- and host-scoped stable process identifier")
            if value
            else (None, "Stable process identity is missing; PID is not substituted")
        )
    values = []
    for path in join["fields"]:
        present, value = pointer(record["event"], path)
        key = (
            path[1:].replace("~1", "/").replace("~0", "~")
            if path.count("/") == 1
            else None
        )
        trace = record["mapping"].get(key, {})
        if (
            not present
            or trace.get("present") is False
            or trace.get("state") in {"conflict", "conversion_error"}
            or type(value) not in (str, int)
            or value == ""
        ):
            return (
                None,
                "Explicit join field is missing, ambiguous or unsupported: " + path,
            )
        values.append([path, type(value).__name__, value])
    return ["explicit", join["namespace"], values], join["evidence"]


def time_check(chosen, scenario):
    flat = [r for step in chosen for r in step]
    same_host = len({r["host_identity"]["host_id"] for r in flat}) == 1
    bounds = {}
    for record in flat:
        timing = record["time"]
        if same_host:
            low = high = timing["observed_utc"]
        else:
            low, high = timing["earliest_utc"], timing["latest_utc"]
        if not low or not high:
            return {
                "result": None,
                "reason": "Missing timestamp or unmeasured cross-host clock bounds",
                "basis": "observed_same_host" if same_host else "declared_clock_bounds",
            }
        bounds[record["reference"]["record_number"]] = (
            datetime.fromisoformat(low),
            datetime.fromisoformat(high),
        )
    uncertain = False
    links = []
    if scenario["order"] == "ordered":
        for before, after in zip(chosen, chosen[1:]):
            for left in before:
                for right in after:
                    a, b = (
                        bounds[left["reference"]["record_number"]],
                        bounds[right["reference"]["record_number"]],
                    )
                    result = True if a[1] < b[0] else False if a[0] >= b[1] else None
                    links.append(
                        {
                            "before": left["reference"]["record_number"],
                            "after": right["reference"]["record_number"],
                            "result": result,
                        }
                    )
                    if result is False:
                        return {
                            "result": False,
                            "reason": "Strict step order is contradicted by timestamps",
                            "links": links,
                        }
                    uncertain |= result is None
    low = max(b[0] for b in bounds.values()) - min(b[1] for b in bounds.values())
    high = max(b[1] for b in bounds.values()) - min(b[0] for b in bounds.values())
    minimum, maximum = max(0, low.total_seconds()), high.total_seconds()
    if minimum > scenario["max_span_seconds"]:
        result, reason = (
            False,
            "Even the minimum possible span exceeds the scenario window",
        )
    elif maximum > scenario["max_span_seconds"] or uncertain:
        result, reason = (
            None,
            "Clock bounds do not establish order and window conclusively",
        )
    else:
        result, reason = (
            True,
            "Selected distinct occurrences satisfy step order and window",
        )
    return {
        "result": result,
        "reason": reason,
        "basis": "observed_same_host" if same_host else "declared_clock_bounds",
        "span_min_seconds": minimum,
        "span_max_seconds": maximum,
        "links": links,
        "bounds": [
            {
                "record": number,
                "earliest": pair[0].isoformat(),
                "latest": pair[1].isoformat(),
            }
            for number, pair in sorted(bounds.items())
        ],
    }


def duplicate_records(assessment):
    with closing(sqlite3.connect(assessment / "assessment.sqlite")) as connection:
        repeated = set()
        for column in ("source_key", "content_key", "native_key"):
            repeated.update(
                row[0]
                for row in connection.execute(
                    f"SELECT ordinal FROM records WHERE {column} IN (SELECT {column} FROM records WHERE {column} IS NOT NULL GROUP BY {column} HAVING COUNT(*) > 1)"
                )
            )
    return repeated


def correlate(records, scenario, duplicates=(), identity_conflicts=False, limits=None):
    limits = limits or LIMITS
    groups = defaultdict(lambda: [[] for _ in scenario["steps"]])
    checks = []
    unknown = not records
    counts = [
        {
            "step": s["id"],
            "match": 0,
            "no_match": 0,
            "unknown": 0,
            "excluded_attachment": 0,
        }
        for s in scenario["steps"]
    ]
    for record in records:
        key, basis = join_identity(record, scenario["join"])
        number = record["reference"]["record_number"]
        for index, step in enumerate(scenario["steps"]):
            if (
                step.get("attachments")
                and record["reference"]["attachment"] not in step["attachments"]
            ):
                counts[index]["excluded_attachment"] += 1
                continue
            trace = evaluate(step["where"], record["event"], record["mapping"])
            result = None if trace["unknown_checks"] else trace["result"]
            reasons = []
            if result is not False:
                if key is None:
                    reasons.append(basis)
                if identity_conflicts:
                    reasons.append(
                        "Collection contract contains conflicting host identities"
                    )
                if number in duplicates:
                    reasons.append(
                        "Repeated source, native ID or identical-content candidate cannot establish an independent occurrence"
                    )
                if record["issues"]:
                    reasons.extend(record["issues"])
                if reasons:
                    result = None
            label = (
                "match"
                if result is True
                else "no_match" if result is False else "unknown"
            )
            counts[index][label] += 1
            unknown |= result is None
            checks.append(
                {
                    "step": step["id"],
                    "record": number,
                    "reference": record["reference"],
                    "result": result,
                    "predicate": trace,
                    "join_key": key,
                    "join_basis": basis,
                    "issues": reasons,
                }
            )
            if result is True:
                groups[canonical(key)][index].append(record)
    matches, rejected = [], []
    budget = {"nodes": 0, "limited": False}
    group_reports = []
    for group_key, pools in sorted(groups.items()):
        group_reports.append(
            {
                "join_key": json.loads(group_key),
                "steps": [
                    {"id": s["id"], "required": s["min_count"], "available": len(pool)}
                    for s, pool in zip(scenario["steps"], pools)
                ],
            }
        )
        if any(
            len(pool) < step["min_count"]
            for step, pool in zip(scenario["steps"], pools)
        ):
            continue

        def visit(index, chosen, used):
            nonlocal unknown
            if budget["limited"]:
                return
            if index == len(pools):
                timing = time_check(chosen, scenario)
                sequence = {
                    "join_key": json.loads(group_key),
                    "steps": [
                        {
                            "id": s["id"],
                            "records": [dict(r["reference"]) for r in selected],
                        }
                        for s, selected in zip(scenario["steps"], chosen)
                    ],
                    "time": timing,
                }
                if timing["result"] is True:
                    matches.append(sequence)
                    if len(matches) >= limits["matches"]:
                        budget["limited"] = True
                else:
                    unknown |= timing["result"] is None
                    if len(rejected) < 100:
                        rejected.append(sequence)
                return
            for selected in combinations(
                pools[index], scenario["steps"][index]["min_count"]
            ):
                budget["nodes"] += 1
                if budget["nodes"] > limits["search_nodes"]:
                    budget["limited"] = True
                    return
                ids = {r["reference"]["record_number"] for r in selected}
                if ids & used:
                    continue
                visit(index + 1, chosen + [selected], used | ids)
                if budget["limited"]:
                    return

        visit(0, [], set())
        if budget["limited"]:
            break
    outcome = (
        "matched"
        if matches
        else (
            "insufficient_data"
            if unknown or budget["limited"]
            else "not_matched_in_selection"
        )
    )
    return {
        "outcome": outcome,
        "step_counts": counts,
        "matches": matches,
        "rejected_samples": rejected,
        "groups": group_reports,
        "checks": checks,
        "uncertain_candidates": unknown,
        "search": budget,
    }


def write_report(output, report):
    (output / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    sections = []
    for index, match in enumerate(report.get("matches", []), 1):
        chain = (
            "<ol>"
            + "".join(
                "<li>"
                + escape(step["id"])
                + ": "
                + ", ".join(
                    '<a href="'
                    + escape(ref.get("check_page", "checks-0001.html"), quote=True)
                    + '">record '
                    + str(ref["record_number"])
                    + "</a>"
                    for ref in step["records"]
                )
                + "</li>"
                for step in match["steps"]
            )
            + "</ol>"
        )
        sections.append(
            "<article><h2>Supported sequence "
            + str(index)
            + "</h2>"
            + chain
            + render_value(match)
            + "</article>"
        )
    (output / "report.html").write_text(
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>Scenario evidence</title>'
        + STYLE
        + "<body><h1>Scenario evidence</h1>"
        + render_value(
            {
                k: v
                for k, v in report.items()
                if k not in {"matches", "rejected_samples", "groups"}
            }
        )
        + "".join(sections)
        + "<details><summary>Group thresholds</summary>"
        + render_value(report.get("groups", []))
        + "</details><details><summary>Rejected or uncertain sequences (first 100)</summary>"
        + render_value(report.get("rejected_samples", []))
        + "</details>"
        + (
            '<p><a href="checks-0001.html">Per-event predicate and join checks</a></p>'
            if report.get("check_pages")
            else ""
        )
        + "</body></html>",
        encoding="utf-8",
    )


def run_scenario(case, spec, output, contract=None):
    case, output = Path(case).resolve(), Path(output).resolve()
    if output.is_relative_to(case) or case.is_relative_to(output):
        raise ValueError("Scenario output must be separate from the case")
    raw = Path(spec).read_bytes()
    scenario = validate_scenario(DECODER.decode(raw.decode("utf-8-sig")))
    output.mkdir(parents=True, exist_ok=False)
    (output / "scenario.json").write_bytes(raw)
    report = {
        "schema_version": 1,
        "contract": CONTRACT,
        "name": scenario["name"],
        "status": "error",
        "outcome": "not_evaluated",
        "started_at": utc_now(),
        "scenario_sha256": file_hash(output / "scenario.json"),
        "scope": "Patterns in supplied evidence under explicit join/time declarations; not causality, compromise or a SIEM alert",
        "limits": dict(LIMITS),
        "limitations": [
            "Absence in selected exports does not prove an action never occurred",
            "Same-host ordering uses recorded wall-clock timestamps; clock rollback and collector coverage are not certified",
        ],
        "atomic_tests_executed": 0,
    }
    try:
        assessment = output / "assessment"
        assessed = assess_case(case, assessment, contract)
        if assessed["status"] not in {"passed", "needs_verification"}:
            raise ValueError(
                "Evidence assessment did not complete: " + str(assessed.get("reason"))
            )
        labels = {c["attachment"] for c in assessed["collections"]}
        missing = sorted(
            {
                a
                for s in scenario["steps"]
                for a in s.get("attachments", [])
                if a not in labels
            }
        )
        if missing:
            raise ValueError(
                "Scenario references unknown attachment labels: " + ", ".join(missing)
            )
        report["case_sha256"] = assessed["case_sha256"]
        report["assessment_sha256"] = file_hash(assessment / "report.json")
        report["records_sha256"] = file_hash(assessment / "records.jsonl")
        report["coverage_issues"] = [
            {"attachment": c["attachment"], "issues": c["issues"]}
            for c in assessed["collections"]
            if c["issues"]
        ]
        if assessed["counts"]["records"] > LIMITS["records"]:
            report.update(
                status="needs_verification",
                outcome="insufficient_data",
                reason="Record limit exceeded; no correlation evaluated",
            )
        else:
            records = [
                json.loads(line)
                for line in (assessment / "records.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            result = correlate(
                records,
                scenario,
                duplicate_records(assessment),
                bool(assessed["identity_conflicts"]),
            )
            checks = result.pop("checks")
            with (output / "checks.jsonl").open("x", encoding="utf-8") as stream:
                for check in checks:
                    stream.write(canonical(check) + "\n")
            pages = []
            for offset in range(0, max(1, len(checks)), 100):
                page = f"checks-{offset//100+1:04d}.html"
                pages.append(page)
                body = "".join(
                    '<article id="check-'
                    + str(offset + i + 1)
                    + '"><h2>'
                    + escape(c["step"])
                    + " / record "
                    + str(c["record"])
                    + "</h2>"
                    + render_value(c)
                    + "</article>"
                    for i, c in enumerate(checks[offset : offset + 100])
                )
                previous = (
                    f'<a href="checks-{offset//100:04d}.html">Previous</a>'
                    if offset
                    else ""
                )
                following = (
                    f'<a href="checks-{offset//100+2:04d}.html">Next</a>'
                    if offset + 100 < len(checks)
                    else ""
                )
                (output / page).write_text(
                    '<!doctype html><html lang="en"><meta charset="utf-8"><title>Scenario predicate checks</title>'
                    + STYLE
                    + '<body><a href="report.html">Scenario summary</a> '
                    + previous
                    + " "
                    + following
                    + body
                    + "</body></html>",
                    encoding="utf-8",
                )
            locations = {
                (
                    c["step"],
                    c["record"],
                ): f"checks-{index//100+1:04d}.html#check-{index+1}"
                for index, c in enumerate(checks)
            }
            for match in result["matches"]:
                for step in match["steps"]:
                    for ref in step["records"]:
                        ref["check_page"] = locations[
                            (step["id"], ref["record_number"])
                        ]
            report.update(result)
            report["check_pages"] = pages
            report["checks_sha256"] = file_hash(output / "checks.jsonl")
            review = (
                result["outcome"] == "insufficient_data"
                or result["uncertain_candidates"]
                or result["search"]["limited"]
                or bool(report["coverage_issues"])
                or bool(assessed["identity_conflicts"])
            )
            report["status"] = "needs_verification" if review else "passed"
            report["reason"] = {
                "matched": "At least one distinct evidence sequence satisfies the declared predicates, join and time constraints",
                "not_matched_in_selection": "No sequence satisfies this scenario in the supplied selection; this does not prove absence of activity",
                "insufficient_data": "Identity, predicate, duplicate, time uncertainty or search limits prevent a conclusive result",
            }[result["outcome"]]
        with case_lock(case):
            verify_case(case)
            if file_hash(case / "case.json") != report["case_sha256"]:
                raise ValueError("Case changed during scenario analysis")
    except KeyboardInterrupt:
        report.pop("matches", None)
        report.update(
            status="interrupted",
            outcome="not_evaluated",
            reason="Scenario interrupted; retained output is incomplete",
        )
    except Exception as exc:
        report.pop("matches", None)
        report.update(
            status="error",
            outcome="not_evaluated",
            reason=str(exc),
            error_type=type(exc).__name__,
        )
    report["finished_at"] = utc_now()
    write_report(output, report)
    return report
