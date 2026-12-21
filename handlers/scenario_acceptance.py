from reporting import atomic_write
from reporting.security import STATIC_POLICY
import copy
import json
from pathlib import Path
from handlers.case_store import create_case, add_dataset
from handlers.evidence import import_dump
from handlers.scenario import run_scenario
from reporting.dump_report import STYLE
from reporting.html_report import render_value


def fixture_events():
    return [
        {
            "timestamp": f"2026-12-08T10:00:0{i}Z",
            "host": "host-a",
            "host_id": "stable-a",
            "event_id": kind,
            "native_record_id": str(i + 1),
            "channel": "fixture",
            "provider": "fixture",
            "process_id": 42,
            "process_entity_id": "entity-a",
            "user_id": "reviewed-session",
            "command_line": f"fixture {kind}",
        }
        for i, kind in enumerate(["1", "11", "3"])
    ]


def fixture_scenario():
    return {
        "schema_version": 1,
        "name": "process-file-network",
        "description": "Synthetic process sequence, not an actual attack or alert",
        "join": {"kind": "process"},
        "order": "ordered",
        "max_span_seconds": 10,
        "steps": [
            {
                "id": name,
                "min_count": 1,
                "where": {"field": "/event_id", "op": "equals", "value": kind},
            }
            for name, kind in [("start", "1"), ("file", "11"), ("network", "3")]
        ],
    }


def build_case(project, output, events, clock=False):
    output.mkdir(parents=True, exist_ok=False)
    source = output / "events.jsonl"
    source.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    import_dump(project, source, output / "dataset", profile="generic-v2")
    create_case(output / "case", "Scenario fixture")
    add_dataset(output / "case", output / "dataset", label="events")
    hosts = []
    for host in sorted({e["host"] for e in events}):
        item = {
            "id": host,
            "selectors": [
                {
                    "attachment": "events",
                    "fields": {"host": host},
                    "evidence": "Synthetic fixture identity",
                }
            ],
        }
        if clock:
            item["clock"] = {
                "offset_seconds": 0,
                "uncertainty_seconds": 0,
                "evidence": "Synthetic exact time; not a real measurement",
            }
        hosts.append(item)
    contract = {
        "schema_version": 1,
        "author": "Fixture",
        "hosts": hosts,
        "collections": [
            {
                "attachment": "events",
                "source": "fixture-stream",
                "query": "all fixture records",
                "start": "2026-12-08T09:00:00Z",
                "end": "2026-12-08T11:00:00Z",
                "expected_hosts": [h["id"] for h in hosts],
                "export_complete": True,
                "reported_total": len(events),
                "record_limit": None,
                "errors": [],
            }
        ],
    }
    cp = output / "collection.json"
    cp.write_text(json.dumps(contract), encoding="utf-8")
    return output / "case", cp


def run_scenario_acceptance(project, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    base = fixture_scenario()
    events = fixture_events()
    variants = []
    variants.append(("ordered", events, base, False, "matched"))
    wrong = copy.deepcopy(events)
    wrong[0]["timestamp"] = "2026-12-08T10:00:05Z"
    variants.append(("wrong-order", wrong, base, False, "not_matched_in_selection"))
    narrow = copy.deepcopy(base)
    narrow["max_span_seconds"] = 1
    variants.append(
        ("outside-window", events, narrow, False, "not_matched_in_selection")
    )
    absent = events[:2]
    variants.append(("missing-step", absent, base, False, "not_matched_in_selection"))
    uncertain = copy.deepcopy(events)
    uncertain[2].pop("process_entity_id")
    variants.append(("pid-only", uncertain, base, False, "insufficient_data"))
    cross = copy.deepcopy(events)
    cross[2]["host"] = "host-b"
    cross[2]["host_id"] = "stable-b"
    explicit = copy.deepcopy(base)
    explicit["join"] = {
        "kind": "explicit",
        "fields": ["/user_id"],
        "namespace": "reviewed-fixture",
        "evidence": "Synthetic shared session token",
    }
    variants.append(
        ("cross-host-unknown-clock", cross, explicit, False, "insufficient_data")
    )
    variants.append(("cross-host-bounded", cross, explicit, True, "matched"))
    repeated = copy.deepcopy(events)
    repeated.insert(1, copy.deepcopy(events[0]))
    variants.append(
        ("duplicate-occurrence", repeated, base, False, "insufficient_data")
    )
    checks = []
    for name, records, spec, clock, expected in variants:
        directory = output / name
        case, contract = build_case(project, directory, records, clock)
        sp = directory / "scenario.json"
        sp.write_text(json.dumps(spec), encoding="utf-8")
        result = run_scenario(case, sp, directory / "result", contract)
        passed = result["outcome"] == expected and result["status"] in {
            "passed",
            "needs_verification",
        }
        checks.append(
            {
                "name": name,
                "status": "passed" if passed else "failed",
                "expected": expected,
                "observed": result["outcome"],
                "report": f"{name}/result/report.json",
                "html": f"{name}/result/report.html",
            }
        )
    report = {
        "status": (
            "passed" if all(c["status"] == "passed" for c in checks) else "failed"
        ),
        "scope": "Eight synthetic scenario controls, not live correlation readiness",
        "atomic_tests_executed": 0,
        "checks": checks,
    }
    atomic_write.write_json(output / "report.json", report, newline=False, ensure_ascii=True)
    links = "".join(
        '<p><a href="' + c["html"] + '">' + c["name"] + "</a></p>" for c in checks
    )
    atomic_write.write_text(
        output / "report.html",
        '<!doctype html><html lang="en"><meta charset="utf-8">' + STATIC_POLICY + '<title>Scenario acceptance</title>'
        + STYLE
        + "<body><h1>Scenario acceptance</h1>"
        + render_value(report)
        + links
        + "</body></html>",
    )
    return report
