import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.matching import report_handler, validate_rule
from handlers.rule_contract import (
    RuleValidationError,
    inspect_rule,
    compatibility_matrix,
)
from handlers.file_handlers import load_sigma_rule
from reporting.explanation import explain_evaluation
from reporting.report import evaluate_test_case
from reporting.regression import classify_comparison


def rule(
    key="CommandLine|contains", expected: object = "--review", condition="selection"
):
    return {
        "title": "Contract fixture",
        "logsource": {"product": "windows"},
        "detection": {"selection": {key: expected}, "condition": condition},
    }


def event(fields=None):
    return {
        "record_id": "one",
        "event_id": "1",
        "computer": "host-a",
        "channel": "Sysmon",
        "provider": "Microsoft-Windows-Sysmon",
        "system_time": "2026-12-07T10:00:00Z",
        "source": {"product": "windows"},
        "data_fields": fields or {},
    }


class RuleContractTests(unittest.TestCase):
    def evaluate(self, fields, candidate=None):
        return report_handler([event(fields)], candidate or rule())[0]

    def test_text_semantic_corpus(self):
        cases = [
            ("contains", "--review", "cmd --REVIEW", True),
            ("contains", "--review", "cmd --benign", False),
            ("startswith", "cmd", "cmd /c echo", True),
            ("startswith", "cmd", "x cmd", False),
            ("endswith", "exe", "cmd.exe", True),
            ("endswith", "exe", "cmd.exe\n", False),
            ("", "a?c*", "ABCtail", True),
            ("", r"a\*b", "a*b", True),
            ("", r"a\*b", "axxb", False),
            ("cased", "ABC", "abc", False),
            ("contains|cased", "ABC", "xABCx", True),
            ("", "", "", True),
        ]
        for modifier, expected, actual, decision in cases:
            with self.subTest(modifier=modifier, expected=expected, actual=actual):
                candidate = rule(
                    "CommandLine" + ("|" + modifier if modifier else ""), expected
                )
                result = self.evaluate({"CommandLine": actual}, candidate)
                self.assertIs(result["Selection"], decision)
                self.assertEqual(
                    result["Decision"], "match" if decision else "no_match"
                )

    def test_numeric_and_cidr_corpus(self):
        for modifier, expected, actual, result in [
            ("gt", 10, "11", True),
            ("gte", 10, 10, True),
            ("lt", 2, 3, False),
            ("lte", "1.5", 1.5, True),
            ("cidr", "192.0.2.0/24", "192.0.2.8", True),
            ("cidr", "2001:db8::/32", "192.0.2.8", False),
        ]:
            with self.subTest(modifier=modifier):
                self.assertIs(
                    self.evaluate(
                        {"Value": actual}, rule("Value|" + modifier, expected)
                    )["Selection"],
                    result,
                )

    def test_missing_under_not_is_unknown(self):
        result = self.evaluate({}, rule(condition="not selection"))
        self.assertIsNone(result["Selection"])
        self.assertIsNone(result["Condition Explanation"]["Result"])
        self.assertIsNone(result["Block Results"]["selection"])
        self.assertEqual(result["Decision"], "insufficient_data")
        self.assertIn("is absent", explain_evaluation(result)["summary"])

    def test_unknown_branch_never_disappears(self):
        for condition in [
            "selection or missing",
            "selection and missing",
            "not missing",
        ]:
            with self.subTest(condition=condition):
                candidate = rule(condition=condition)
                candidate["detection"]["missing"] = {"Missing": "x"}
                result = self.evaluate({"CommandLine": "--review"}, candidate)
                self.assertIsNone(result["Selection"])
                self.assertIsNone(result["Condition Explanation"]["Result"])

    def test_presence_null_empty_and_empty_array(self):
        for fields, expected in [
            ({}, False),
            ({"Value": None}, True),
            ({"Value": ""}, True),
            ({"Value": []}, True),
        ]:
            with self.subTest(fields=fields):
                self.assertIs(
                    self.evaluate(fields, rule("Value|exists", True))["Selection"],
                    expected,
                )
        self.assertTrue(
            self.evaluate({"Value": None}, rule("Value", None))["Selection"]
        )
        self.assertFalse(self.evaluate({"Value": ""}, rule("Value", None))["Selection"])
        self.assertIsNone(self.evaluate({}, rule("Value", None))["Selection"])
        self.assertFalse(self.evaluate({"Value": []}, rule("Value", "x"))["Selection"])

    def test_multivalue_witnesses_and_unknown(self):
        result = self.evaluate(
            {"Value": ["alpha", "beta"]}, rule("Value|all", ["alpha", "beta"])
        )
        self.assertTrue(result["Selection"])
        checks = result["Checks"]["selection"]["Value|all"]["Value Checks"]
        self.assertTrue(checks[0]["Elements"][0]["result"])
        self.assertTrue(checks[1]["Elements"][1]["result"])
        for actual in [["alpha", {}], True, None, {"value": "alpha"}]:
            with self.subTest(actual=actual):
                self.assertIsNone(
                    self.evaluate({"Value": actual}, rule("Value", "alpha"))[
                        "Selection"
                    ]
                )

    def test_boolean_precedence(self):
        candidate = rule("Value", "no", "selection or b and not c")
        candidate["detection"].update(b={"Value": "yes"}, c={"Value": "no"})
        self.assertTrue(self.evaluate({"Value": "yes"}, candidate)["Selection"])
        candidate["detection"]["condition"] = "(selection or b) and c"
        self.assertFalse(self.evaluate({"Value": "yes"}, candidate)["Selection"])

    def test_logsource_unknown_distinguished_from_mismatch(self):
        for source, decision in [
            ({}, "insufficient_data"),
            ({"product": "linux"}, "not_applicable"),
        ]:
            item = event({"CommandLine": "--review"})
            item["source"] = source
            result = report_handler([item], rule())[0]
            self.assertEqual(result["Decision"], decision)
            self.assertEqual(result["Checks"], {})

    def test_unsupported_constructs(self):
        candidates = []
        for key in ["correlation", "action"]:
            candidate = rule()
            candidate[key] = {}
            candidates.append(candidate)
        for condition in ["1 of selection*", ["selection"], "selection | count() > 2"]:
            candidate = rule(condition=condition)
            candidates.append(candidate)
        candidate = rule()
        candidate["detection"]["timeframe"] = "5m"
        candidates.append(candidate)
        candidate = rule()
        candidate["detection"]["selection"] = ["keyword"]
        candidates.append(candidate)
        candidates.extend(
            rule("Value|" + modifier, "x")
            for modifier in ["re", "fieldref", "base64", "contains|endswith"]
        )
        for candidate in candidates:
            with self.subTest(candidate=candidate):
                with self.assertRaises(RuleValidationError) as caught:
                    validate_rule(candidate)
                self.assertEqual(caught.exception.category, "unsupported_rule")
                self.assertTrue(caught.exception.location)

    def test_unused_blocks_are_validated(self):
        candidate = rule()
        candidate["detection"]["unused"] = {"Value|re": "x"}
        with self.assertRaises(RuleValidationError):
            validate_rule(candidate)

    def test_invalid_expected_values(self):
        for key, value in [
            ("Value", []),
            ("Value", True),
            ("Value", [None]),
            ("Value|exists", "true"),
            ("Value|all", "x"),
            ("Value|cidr", "192.0.2.1/24"),
            ("Value|gt", "nan"),
        ]:
            with self.subTest(key=key, value=value):
                with self.assertRaises(RuleValidationError):
                    validate_rule(rule(key, value))

    def test_condition_limits_and_undefined_reference(self):
        for condition in [
            "unknown",
            "selection and",
            "(" * 33 + "selection" + ")" * 33,
            "not " * 257 + "selection",
            " " * 4097 + "selection",
        ]:
            with self.subTest(condition=condition[:30]):
                with self.assertRaises(RuleValidationError):
                    validate_rule(rule(condition=condition))

    def test_duplicate_yaml_rejected_without_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "rule.yaml"
            for text in [
                "logsource: {product: windows, product: linux}",
                "detection:\n  selection: {Value: a, Value: b}\n  condition: selection",
            ]:
                p.write_text(text)
                with self.assertRaises(RuleValidationError) as caught:
                    load_sigma_rule(p)
                self.assertIn("Duplicate YAML key", str(caught.exception))

    def test_yaml_merge_and_multidocument_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "rule.yaml"
            for text in [
                "base: &base {a: b}\nmerged: {<<: *base}",
                "title: first\n---\ntitle: second",
            ]:
                p.write_text(text)
                with self.assertRaises(RuleValidationError):
                    load_sigma_rule(p)

    def test_inspection_is_inert_and_records_hash_and_unused(self):
        import yaml

        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "rule.yaml"
            candidate = rule()
            candidate["detection"]["unused"] = {"Other": "value"}
            p.write_text(yaml.safe_dump(candidate))
            before = p.read_bytes()
            result = inspect_rule(p)
            self.assertEqual(result["status"], "passed")
            self.assertEqual(result["unused_blocks"], ["unused"])
            self.assertEqual(len(result["sha256"]), 64)
            self.assertEqual(p.read_bytes(), before)

    def test_inspect_cli_and_json_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.yaml"
            p.write_text(
                "logsource: {product: windows}\ndetection: {selection: {Value: x}, condition: missing}"
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "main.py"),
                    "rule",
                    "inspect",
                    str(p),
                    "--json",
                ],
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 2)
            report = json.loads(completed.stdout)
            self.assertEqual(report["category"], "invalid_rule")
            self.assertNotIn(b"\x1b", completed.stdout)

    def test_evidence_chain_agrees_with_decision(self):
        for fields in [{}, {"CommandLine": "--review"}, {"CommandLine": "--benign"}]:
            result = self.evaluate(fields)
            chain = result["Evidence Chain"]
            self.assertEqual(chain["source"]["record_id"], "one")
            self.assertEqual(chain["decision"], result["Decision"])
            self.assertEqual(chain["condition"]["Result"], result["Selection"])
            self.assertEqual(chain["fields"], result["Checks"])

    def test_unknown_cannot_satisfy_negative_expectation(self):
        item = event({})
        result = self.evaluate({})
        case = {
            "schema_version": 1,
            "case_id": "case",
            "session_id": "session",
            "description": "Negative control",
            "evidence": {
                "method": "manual_record_ids",
                "reason": "Reviewed fixture",
                "record_ids": ["one"],
            },
            "expectation": {"scope": "selected_events", "expected_rule_match": False},
        }
        evaluation = evaluate_test_case(
            case,
            {"session_id": "session", "collection": {"status": "completed"}},
            [item],
            [result],
        )
        self.assertEqual(evaluation["status"], "insufficient_data")
        self.assertIsNone(evaluation["observed_rule_match"])
        self.assertEqual(
            classify_comparison({"status": "met"}, evaluation), "insufficient_data"
        )

    def test_packaged_semantic_acceptance(self):
        from handlers.rule_acceptance import run_rule_acceptance

        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "acceptance"
            report = run_rule_acceptance(output)
            self.assertEqual(report["status"], "passed", report)
            self.assertEqual(len(report["checks"]), 14)
            self.assertTrue((output / "report.html").is_file())
            with self.assertRaises(FileExistsError):
                run_rule_acceptance(output)

    def test_dump_and_engine_agree_with_provenance(self):
        import yaml
        from handlers.evidence import import_dump
        from handlers.dump_analysis import analyze_dump

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source = root / "events.jsonl"
            source.write_text(
                "\n".join(
                    json.dumps(value)
                    for value in [
                        {"host": "host-a", "command_line": "--review"},
                        {"host": "host-a", "command_line": "--benign"},
                        {"host": "host-a"},
                    ]
                )
            )
            imported = import_dump(ROOT, source, root / "dataset", profile="generic-v1")
            mapping = root / "mapping.json"
            mapping.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "id": "reviewed-fixture",
                        "logsource": {"product": "windows"},
                        "fields": {},
                    }
                )
            )
            candidate = root / "rule.yaml"
            candidate.write_text(yaml.safe_dump(rule()))
            report = analyze_dump(
                ROOT,
                root / "dataset",
                root / "analysis",
                rule=candidate,
                mapping_path=mapping,
            )
            self.assertEqual(report["status"], "needs_verification")
            rows = [
                json.loads(line)
                for line in (root / "analysis/rule-0001/events.jsonl")
                .read_text()
                .splitlines()
            ]
            self.assertEqual(
                [row["status"] for row in rows],
                ["match", "no_match", "insufficient_data"],
            )
            for index, row in enumerate(rows, 1):
                chain = row["engine_evaluation"]["Evidence Chain"]
                self.assertEqual(chain["decision"], row["status"])
                self.assertEqual(
                    chain["source"]["sha256"], imported["files"][0]["sha256"]
                )
                self.assertEqual(chain["source"]["locator"], {"line": index})
                self.assertIn("CommandLine", chain["mapping"])

    def test_known_source_mismatch_takes_priority_over_unknown(self):
        candidate = rule()
        candidate["logsource"]["category"] = "process_creation"
        item = event({"CommandLine": "--review"})
        item["source"] = {"product": "linux"}
        self.assertEqual(
            report_handler([item], candidate)[0]["Decision"], "not_applicable"
        )

    def test_invalid_utf8_is_a_rule_error(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "rule.yaml"
            path.write_bytes(b"title: \xff")
            result = inspect_rule(path)
            self.assertEqual(result["category"], "invalid_rule")
            self.assertEqual(result["location"], "yaml.encoding")

    def test_real_offline_sigma_stage_uses_unknown_expectations(self):
        from handlers.offline_acceptance import OfflineAcceptance

        with tempfile.TemporaryDirectory() as d:
            report = OfflineAcceptance(ROOT, Path(d) / "offline", stages=[2]).run()
            self.assertEqual(report["status"], "passed", report)
            self.assertEqual(
                [
                    check["status"]
                    for check in next(
                        stage for stage in report["stages"] if stage["id"] == "02-sigma"
                    )["checks"]
                ],
                ["passed"] * 4,
            )

    def test_matrix_has_explicit_boundary(self):
        matrix = compatibility_matrix()
        self.assertIn("not backend equivalence", matrix["scope"])
        self.assertIn("not_applicable", matrix["decisions"])
        self.assertIn("unsupported_rule", matrix["rule_errors"])


if __name__ == "__main__":
    unittest.main()
