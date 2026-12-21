from reporting import atomic_write
from reporting.security import STATIC_POLICY
import copy
from pathlib import Path

from handlers.case_assessment import assess_case
from handlers.case_store import add_dataset, create_case
from handlers.evidence import canonical, import_dump
from reporting.html_report import render_value
from reporting.dump_report import STYLE


def run_multihost(project, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    case = output / "case"
    create_case(case, "Synthetic two-host evidence acceptance")
    events = [
        {
            "timestamp": "2026-12-07T10:00:00Z",
            "host": "server." + h + ".example",
            "host_id": "host-" + h,
            "event_id": "1",
            "native_record_id": "10",
            "channel": "Sysmon",
            "provider": "fixture",
            "process_id": 42,
            "process_entity_id": "entity-" + h,
            "user": "alice",
            "user_domain": h,
            "command_line": "example.exe --" + h,
        }
        for h in ("a", "b")
    ]
    source = output / "events.jsonl"
    source.write_text("\n".join(canonical(e) for e in events), encoding="utf-8")
    dataset = output / "dataset"
    imported = import_dump(project, source, dataset, profile="generic-v2")
    if imported["status"] not in {"passed", "passed_with_warnings"}:
        raise ValueError("Synthetic fixture import failed")
    add_dataset(case, dataset, label="processes")
    contract = {
        "schema_version": 1,
        "author": "Synthetic acceptance",
        "hosts": [
            {
                "id": h,
                "selectors": [
                    {
                        "attachment": "processes",
                        "fields": {"host_id": "host-" + h},
                        "evidence": "Synthetic host inventory",
                    }
                ],
                "clock": {
                    "offset_seconds": 0,
                    "uncertainty_seconds": 1,
                    "evidence": "Synthetic known clock",
                },
            }
            for h in ("a", "b")
        ],
        "collections": [
            {
                "attachment": "processes",
                "source": "fixture",
                "query": "two fixture records",
                "start": "2026-12-07T09:00:00Z",
                "end": "2026-12-07T11:00:00Z",
                "expected_hosts": ["a", "b"],
                "export_complete": True,
                "reported_total": 2,
                "record_limit": None,
                "errors": [],
            }
        ],
    }
    report = {
        "schema_version": 1,
        "status": "error",
        "scope": "synthetic_multi_host_evidence_acceptance_not_real_host_certification",
        "atomic_tests_executed": 0,
        "host_configuration_changes": False,
        "checks": [],
    }

    def check(name, value, expected_status, inspect):
        path = output / (name + ".contract.json")
        if value is not None:
            path.write_text(canonical(value), encoding="utf-8")
        result = assess_case(case, output / name, path if value is not None else None)
        passed = result["status"] == expected_status and inspect(result)
        report["checks"].append(
            {
                "name": name,
                "status": "passed" if passed else "failed",
                "expected_operation_status": expected_status,
                "actual_operation_status": result["status"],
                "report": name + "/report.json",
                "html": name + "/report.html",
            }
        )

    check(
        "consistent",
        contract,
        "passed",
        lambda r: len(r["hosts"]) == 2 and r["counts"]["records"] == 2,
    )
    check(
        "undeclared",
        None,
        "needs_verification",
        lambda r: r["counts"]["unresolved_host"] == 2,
    )
    ambiguous = copy.deepcopy(contract)
    ambiguous["hosts"][1]["selectors"].append(
        copy.deepcopy(ambiguous["hosts"][0]["selectors"][0])
    )
    check(
        "ambiguous",
        ambiguous,
        "needs_verification",
        lambda r: r["counts"]["ambiguous_host"] == 1,
    )
    missing = copy.deepcopy(contract)
    missing["hosts"].append(
        {
            "id": "missing",
            "selectors": [
                {
                    "attachment": "processes",
                    "fields": {"host_id": "absent"},
                    "evidence": "Negative control",
                }
            ],
        }
    )
    missing["collections"][0]["expected_hosts"].append("missing")
    check(
        "missing-host",
        missing,
        "needs_verification",
        lambda r: r["collections"][0]["missing_hosts"] == ["missing"],
    )
    clock = copy.deepcopy(contract)
    clock["hosts"][0].pop("clock")
    check(
        "unknown-clock",
        clock,
        "needs_verification",
        lambda r: r["counts"]["unverified_clock"] == 1,
    )
    other = output / "repeat-dataset"
    import_dump(project, source, other, profile="generic-v2")
    add_dataset(case, other, label="repeat")
    repeat = copy.deepcopy(contract)
    for host in repeat["hosts"]:
        selector = copy.deepcopy(host["selectors"][0])
        selector["attachment"] = "repeat"
        host["selectors"].append(selector)
    collection = copy.deepcopy(repeat["collections"][0])
    collection["attachment"] = "repeat"
    repeat["collections"].append(collection)
    check(
        "repeat-export",
        repeat,
        "needs_verification",
        lambda r: r["counts"]["records"] == 4
        and r["duplicates"][0]["additional_occurrences"] == 2,
    )
    report["status"] = (
        "passed" if all(c["status"] == "passed" for c in report["checks"]) else "failed"
    )
    atomic_write.write_json(output / "report.json", report, newline=False, ensure_ascii=True)
    atomic_write.write_text(
        output / "report.html",
        '<!doctype html><meta charset="utf-8">' + STATIC_POLICY + '<title>Multi-host acceptance</title><style>'
        + STYLE
        + "</style><h1>Multi-host evidence acceptance</h1>"
        + render_value(report),
    )
    return report
