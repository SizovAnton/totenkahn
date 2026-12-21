from reporting import atomic_write
from reporting.security import STATIC_POLICY
import json
from hashlib import sha256
from html import escape
from pathlib import Path
from handlers.matching import report_handler
from handlers.rule_contract import CONTRACT_ID, inspect_rule
from reporting.explanation import render_explanation


def run_rule_acceptance(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    cases = [
        (
            "positive",
            "Value|contains",
            "--review",
            "cmd --review",
            True,
            "selection",
            "match",
        ),
        (
            "negative",
            "Value|contains",
            "--review",
            "cmd --benign",
            True,
            "selection",
            "no_match",
        ),
        (
            "missing-negated",
            "Value|contains",
            "--review",
            None,
            False,
            "not selection",
            "insufficient_data",
        ),
        ("null-is-not-empty", "Value", None, "", True, "selection", "no_match"),
        ("present-null", "Value", None, None, True, "selection", "match"),
        ("explicit-absence", "Value|exists", False, None, False, "selection", "match"),
        (
            "all-elements",
            "Value|contains|all",
            ["alpha", "beta"],
            ["alpha", "beta"],
            True,
            "selection",
            "match",
        ),
        (
            "mixed-array",
            "Value",
            "alpha",
            ["alpha", {}],
            True,
            "selection",
            "insufficient_data",
        ),
        ("cased", "Value|cased", "ABC", "abc", True, "selection", "no_match"),
        ("decimal", "Value|gte", 10, "10.5", True, "selection", "match"),
        (
            "invalid-decimal",
            "Value|gt",
            10,
            True,
            True,
            "selection",
            "insufficient_data",
        ),
        ("cidr", "Value|cidr", "192.0.2.0/24", "192.0.2.8", True, "selection", "match"),
    ]
    checks = []
    pages = []
    for name, key, expected, actual, present, condition, decision in cases:
        rule = {
            "title": name,
            "logsource": {"product": "windows"},
            "detection": {"selection": {key: expected}, "condition": condition},
        }
        item = {
            "record_id": name,
            "event_id": "1",
            "computer": "synthetic-host",
            "channel": "Synthetic",
            "provider": "Synthetic",
            "system_time": "2026-12-07T10:00:00Z",
            "source": {"product": "windows"},
            "data_fields": {"Value": actual} if present else {},
        }
        result = report_handler([item], rule)[0]
        passed = result["Decision"] == decision
        if result["Condition Explanation"] is not None:
            passed = (
                passed
                and result["Condition Explanation"]["Result"] is result["Selection"]
            )
        checks.append(
            {
                "name": name,
                "status": "passed" if passed else "failed",
                "expected": decision,
                "actual": result["Decision"],
            }
        )
        (output / (name + ".json")).write_text(
            json.dumps({"rule": rule, "event": item, "evaluation": result}, indent=2),
            encoding="utf-8",
        )
        pages.append(
            "<article><h2>"
            + escape(name)
            + "</h2>"
            + render_explanation(result)
            + "</article>"
        )
    for name, text, category in [
        (
            "unsupported",
            "logsource: {product: windows}\ndetection: {selection: {Value|re: x}, condition: selection}",
            "unsupported_rule",
        ),
        (
            "duplicate-yaml",
            "logsource: {product: windows, product: linux}\ndetection: {selection: {Value: x}, condition: selection}",
            "invalid_rule",
        ),
    ]:
        path = output / (name + ".yaml")
        path.write_text(text, encoding="utf-8")
        inspected = inspect_rule(path)
        checks.append(
            {
                "name": name,
                "status": (
                    "passed"
                    if inspected.get("category") == category
                    and inspected["status"] == "error"
                    else "failed"
                ),
                "expected": category,
                "actual": inspected.get("category"),
            }
        )
        (output / (name + ".json")).write_text(
            json.dumps(inspected, indent=2), encoding="utf-8"
        )
    report = {
        "status": (
            "passed" if all(c["status"] == "passed" for c in checks) else "failed"
        ),
        "contract": CONTRACT_ID,
        "scope": "Synthetic single-event rule semantic acceptance; no SIEM alerts or Atomic execution",
        "atomic_tests_executed": 0,
        "checks": checks,
        "files": {
            p.name: sha256(p.read_bytes()).hexdigest()
            for p in sorted(output.iterdir())
            if p.is_file()
        },
    }
    atomic_write.write_json(output / "report.json", report, newline=False, ensure_ascii=True)
    atomic_write.write_text(
        output / "report.html",
        '<!doctype html><html lang="en"><meta charset="utf-8">' + STATIC_POLICY + '<title>Rule contract acceptance</title><body><h1>Rule contract acceptance</h1><p>'
        + escape(report["scope"])
        + "</p><p>"
        + report["status"]
        + "</p>"
        + "".join(pages)
        + "</body></html>",
    )
    return report
