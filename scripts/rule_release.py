"""Release checks shared by the source suite and Windows executable builder."""
import json
from pathlib import Path
import subprocess

from handlers.rule_contract import CONTRACT_ID

EXPECTED = frozenset("""
positive negative missing-negated null-is-not-empty present-null explicit-absence
all-elements mixed-array cased decimal invalid-decimal cidr group group-missing map-list
alternatives-first-map alternatives-second-map alternatives-incomplete-map
alternatives-wrong-type alternatives-excluded alternatives-unknown-filter
alternatives-unknown-branch unsupported duplicate-yaml
""".split())


def verify_controls(report):
    checks = report["checks"]
    if (
        report["status"] != "passed"
        or report["contract"] != CONTRACT_ID
        or report["atomic_tests_executed"] != 0
        or len(checks) != len(EXPECTED)
        or {row["name"] for row in checks} != EXPECTED
        or any(row["status"] != "passed" or row["expected"] != row["actual"] for row in checks)
    ):
        raise ValueError("Incomplete or inconsistent Sigma semantic controls")


def check_rule_cli(command, directory: Path):
    directory.mkdir()
    rules = directory / "rules"
    rules.mkdir()
    sample = rules / "sample.yml"
    rule = {
        "title": "Synthetic grouped rule", "id": "b1922c03-e59d-4c96-bdb3-8346e5c70103",
        "logsource": {"product": "windows"},
        "detection": {"sel_a": [{"A": "x"}, {"A": "y"}], "condition": "1 of sel*"},
    }
    sample.write_text(json.dumps(rule), encoding="utf-8")

    def invoke(label, expected, *args):
        process = subprocess.run(
            [*command, "rule", *args, "--json"], cwd=directory,
            capture_output=True, timeout=90, stdin=subprocess.DEVNULL,
        )
        (directory / (label + ".json")).write_bytes(process.stdout)
        if process.returncode != expected:
            raise ValueError(f"{label} exited {process.returncode}, expected {expected}")
        return json.loads(process.stdout.decode("utf-8-sig"))

    valid = invoke("valid", 0, "inspect", sample, "--strict")
    baseline = invoke("baseline", 0, "audit", "--rules-dir", rules, "--strict")
    rule["id"] = "invalid"
    sample.write_text(json.dumps(rule), encoding="utf-8")
    relaxed = invoke("relaxed", 0, "inspect", sample)
    strict = invoke("strict", 2, "inspect", sample, "--strict")
    audit = invoke("audit", 2, "audit", "--rules-dir", rules, "--strict",
                   "--baseline", directory / "baseline.json")
    if not (
        valid["contract"] == CONTRACT_ID and valid["schema"]["status"] == "passed"
        and valid["referenced_fields"] == ["A"] and baseline["counts"]["passed"] == 1
        and relaxed["status"] == strict["compatibility"] == "passed"
        and relaxed["schema"]["status"] == strict["schema"]["status"] == "failed"
        and strict["status"] == audit["status"] == "failed"
        and audit["counts"]["passed"] == audit["schema"]["counts"]["failed"] == 1
        and audit["comparison"]["changed_or_unverified"] == ["sample.yml"]
    ):
        raise ValueError("Unexpected Sigma CLI compatibility or strict gate result")
