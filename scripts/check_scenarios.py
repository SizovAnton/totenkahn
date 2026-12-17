import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.scenario import validate_scenario, run_scenario, LIMITS
from handlers.scenario_acceptance import (
    fixture_events,
    fixture_scenario,
    build_case,
    run_scenario_acceptance,
)
from handlers.evidence import file_hash


class ScenarioTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="totenkahn-scenario-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.counter = 0

    def run_case(self, events=None, spec=None, clock=False, modify=None):
        self.counter += 1
        directory = self.root / str(self.counter)
        case, contract = build_case(
            ROOT, directory, events if events is not None else fixture_events(), clock
        )
        if modify:
            value = json.loads(contract.read_text())
            modify(value)
            contract.write_text(json.dumps(value))
        path = directory / "scenario.json"
        path.write_text(json.dumps(spec or fixture_scenario()))
        before = file_hash(case / "case.json")
        report = run_scenario(case, path, directory / "result", contract)
        self.assertEqual(file_hash(case / "case.json"), before)
        return report, directory

    def test_ordered_sequence_and_provenance(self):
        r, d = self.run_case()
        self.assertEqual((r["status"], r["outcome"]), ("passed", "matched"), r)
        self.assertEqual(len(r["matches"]), 1)
        match = r["matches"][0]
        self.assertEqual(match["time"]["span_max_seconds"], 2)
        self.assertEqual(match["time"]["basis"], "observed_same_host")
        self.assertTrue(
            all(ref["source_sha256"] for s in match["steps"] for ref in s["records"])
        )
        self.assertTrue((d / "result/checks-0001.html").is_file())
        self.assertEqual(r["checks_sha256"], file_hash(d / "result/checks.jsonl"))

    def test_order_reversed_not_matched(self):
        events = fixture_events()
        events[0]["timestamp"] = "2026-12-08T10:00:03Z"
        r, _ = self.run_case(events)
        self.assertEqual(r["outcome"], "not_matched_in_selection")
        self.assertIn("order", r["rejected_samples"][0]["time"]["reason"])

    def test_unordered_allows_reversed_events(self):
        events = fixture_events()
        events[0]["timestamp"] = "2026-12-08T10:00:03Z"
        spec = fixture_scenario()
        spec["order"] = "unordered"
        self.assertEqual(self.run_case(events, spec)[0]["outcome"], "matched")

    def test_equal_timestamps_do_not_prove_strict_order(self):
        events = fixture_events()
        events[1]["timestamp"] = events[0]["timestamp"]
        self.assertEqual(
            self.run_case(events)[0]["outcome"], "not_matched_in_selection"
        )

    def test_exact_window_boundary_inclusive(self):
        spec = fixture_scenario()
        spec["max_span_seconds"] = 2
        self.assertEqual(self.run_case(spec=spec)[0]["outcome"], "matched")
        spec["max_span_seconds"] = 1.999
        self.assertEqual(
            self.run_case(spec=spec)[0]["outcome"], "not_matched_in_selection"
        )

    def test_missing_step_only_means_absent_in_selection(self):
        r, _ = self.run_case(fixture_events()[:2])
        self.assertEqual(r["outcome"], "not_matched_in_selection")
        self.assertIn("does not prove", r["reason"])
        self.assertEqual(r["groups"][0]["steps"][2]["available"], 0)

    def test_pid_never_substitutes_for_process_identity(self):
        events = fixture_events()
        events[2].pop("process_entity_id")
        r, _ = self.run_case(events)
        self.assertEqual(r["outcome"], "insufficient_data")
        self.assertFalse(r["matches"])

    def test_same_process_id_on_different_hosts_not_joined(self):
        events = fixture_events()
        events[2]["host"] = "host-b"
        events[2]["host_id"] = "stable-b"
        r, _ = self.run_case(events, clock=True)
        self.assertEqual(r["outcome"], "not_matched_in_selection")
        self.assertEqual(len(r["groups"]), 2)

    def test_missing_predicate_field_remains_unknown_under_not(self):
        spec = fixture_scenario()
        spec["steps"][0]["where"] = {
            "not": {"field": "/absent", "op": "equals", "value": "x"}
        }
        self.assertEqual(self.run_case(spec=spec)[0]["outcome"], "insufficient_data")

    def test_no_contract_does_not_guess_hosts(self):
        case, contract = build_case(ROOT, self.root / "input", fixture_events())
        spec = self.root / "scenario.json"
        spec.write_text(json.dumps(fixture_scenario()))
        r = run_scenario(case, spec, self.root / "result")
        self.assertEqual(r["outcome"], "insufficient_data")

    def cross(self):
        events = fixture_events()
        events[2]["host"] = "host-b"
        events[2]["host_id"] = "stable-b"
        spec = fixture_scenario()
        spec["join"] = {
            "kind": "explicit",
            "fields": ["/user_id"],
            "namespace": "reviewed-session",
            "evidence": "Fixture correlation token",
        }
        return events, spec

    def test_cross_host_requires_clock_bounds(self):
        events, spec = self.cross()
        r, _ = self.run_case(events, spec)
        self.assertEqual(r["outcome"], "insufficient_data")
        self.assertIn("clock", r["rejected_samples"][0]["time"]["reason"])
        r, _ = self.run_case(events, spec, True)
        self.assertEqual(r["outcome"], "matched")
        self.assertEqual(r["matches"][0]["time"]["basis"], "declared_clock_bounds")

    def test_overlapping_clock_intervals_unknown(self):
        events, spec = self.cross()

        def modify(c):
            for h in c["hosts"]:
                h["clock"]["uncertainty_seconds"] = 2

        self.assertEqual(
            self.run_case(events, spec, True, modify)[0]["outcome"], "insufficient_data"
        )

    def test_offset_can_disprove_order(self):
        events, spec = self.cross()

        def modify(c):
            c["hosts"][1]["clock"]["offset_seconds"] = 10

        self.assertEqual(
            self.run_case(events, spec, True, modify)[0]["outcome"],
            "not_matched_in_selection",
        )

    def test_distinct_repetitions_within_step(self):
        events = fixture_events()
        another = copy.deepcopy(events[0])
        another["native_record_id"] = "different"
        another["timestamp"] = "2026-12-08T10:00:00.500Z"
        events.append(another)
        spec = fixture_scenario()
        spec["steps"][0]["min_count"] = 2
        self.assertEqual(self.run_case(events, spec)[0]["outcome"], "matched")
        self.assertEqual(
            self.run_case(fixture_events(), spec)[0]["outcome"],
            "not_matched_in_selection",
        )

    def test_duplicate_export_does_not_meet_threshold(self):
        events = fixture_events()
        events.append(copy.deepcopy(events[0]))
        spec = fixture_scenario()
        spec["steps"][0]["min_count"] = 2
        self.assertEqual(self.run_case(events, spec)[0]["outcome"], "insufficient_data")

    def test_same_native_id_changed_content_not_independent(self):
        events = fixture_events()
        events[1]["native_record_id"] = events[0]["native_record_id"]
        self.assertEqual(self.run_case(events)[0]["outcome"], "insufficient_data")

    def test_single_event_cannot_fill_multiple_steps(self):
        spec = fixture_scenario()
        spec["order"] = "unordered"
        spec["steps"] = spec["steps"][:2]
        spec["steps"][1]["where"] = copy.deepcopy(spec["steps"][0]["where"])
        self.assertEqual(
            self.run_case(spec=spec)[0]["outcome"], "not_matched_in_selection"
        )

    def test_identity_conflicts_block_witness(self):
        events = fixture_events()
        events[1]["host_id"] = "different-stable-id"
        self.assertEqual(self.run_case(events)[0]["outcome"], "insufficient_data")

    def test_incomplete_coverage_separate_from_witness(self):
        r, _ = self.run_case(
            modify=lambda c: c["collections"][0].update(export_complete=False)
        )
        self.assertEqual(r["outcome"], "matched")
        self.assertEqual(r["status"], "needs_verification")
        self.assertTrue(r["coverage_issues"])

    def test_limits_never_become_negative(self):
        with patch.dict(LIMITS, records=2):
            r, _ = self.run_case()
            self.assertEqual(r["outcome"], "insufficient_data")
        with patch.dict(LIMITS, search_nodes=1):
            r, _ = self.run_case()
            self.assertEqual(r["outcome"], "insufficient_data")
            self.assertTrue(r["search"]["limited"])
        with patch.dict(LIMITS, matches=1):
            r, _ = self.run_case()
            self.assertEqual(r["outcome"], "matched")
            self.assertEqual(r["status"], "needs_verification")

    def test_attachment_scope_rejects_unknown_label(self):
        spec = fixture_scenario()
        spec["steps"][0]["attachments"] = ["missing"]
        r, _ = self.run_case(spec=spec)
        self.assertEqual(r["status"], "error")
        self.assertIn("unknown attachment", r["reason"])

    def test_bad_definitions_rejected(self):
        values = []
        for key, value in [
            ("max_span_seconds", True),
            ("max_span_seconds", float("inf")),
            ("order", "causal"),
            ("steps", []),
        ]:
            spec = fixture_scenario()
            spec[key] = value
            values.append(spec)
        for join in [
            {"kind": "pid"},
            {
                "kind": "explicit",
                "fields": ["/process_id"],
                "namespace": "x",
                "evidence": "x",
            },
            {
                "kind": "explicit",
                "fields": ["/user_id"],
                "namespace": "",
                "evidence": "x",
            },
        ]:
            spec = fixture_scenario()
            spec["join"] = join
            values.append(spec)
        spec = fixture_scenario()
        spec["steps"][1]["id"] = spec["steps"][0]["id"]
        values.append(spec)
        spec = fixture_scenario()
        spec["steps"][0]["min_count"] = True
        values.append(spec)
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_scenario(value)

    def test_no_existing_output_overwrite(self):
        r, d = self.run_case()
        before = (d / "result/report.json").read_bytes()
        with self.assertRaises(FileExistsError):
            run_scenario(
                d / "case", d / "scenario.json", d / "result", d / "collection.json"
            )
        self.assertEqual(before, (d / "result/report.json").read_bytes())

    def test_case_integrity_failure_and_interruption(self):
        with patch(
            "handlers.scenario.assess_case", side_effect=ValueError("integrity failure")
        ):
            self.assertEqual(self.run_case()[0]["status"], "error")
        with patch("handlers.scenario.correlate", side_effect=KeyboardInterrupt):
            self.assertEqual(self.run_case()[0]["status"], "interrupted")

    def test_json_cli_and_inert_inspection(self):
        path = self.root / "scenario.json"
        path.write_text(json.dumps(fixture_scenario()))
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "main.py"),
                "scenario",
                "inspect",
                str(path),
                "--json",
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "passed")
        self.assertNotIn(b"\x1b", result.stdout)

    def test_empty_case_is_not_negative_evidence(self):
        from handlers.case_store import create_case

        create_case(self.root / "empty", "Empty case")
        spec = self.root / "scenario.json"
        spec.write_text(json.dumps(fixture_scenario()))
        report = run_scenario(self.root / "empty", spec, self.root / "result")
        self.assertEqual(report["outcome"], "insufficient_data")

    def test_explicit_join_values_remain_typed(self):
        events, spec = self.cross()
        for item in events:
            item["user_id"] = 42
        events[2]["user_id"] = "42"
        report, _ = self.run_case(events, spec, True)
        self.assertEqual(report["outcome"], "not_matched_in_selection")

    def test_case_change_invalidates_supported_witnesses(self):
        from handlers.scenario import file_hash as actual_hash

        def changed(path):
            return "changed" if Path(path).name == "case.json" else actual_hash(path)

        with patch("handlers.scenario.file_hash", side_effect=changed):
            report, _ = self.run_case()
        self.assertEqual(report["status"], "error")
        self.assertEqual(report["outcome"], "not_evaluated")
        self.assertNotIn("matches", report)

    def test_witness_links_reach_check_pages(self):
        report, directory = self.run_case()
        for step in report["matches"][0]["steps"]:
            for ref in step["records"]:
                page, anchor = ref["check_page"].split("#")
                self.assertIn(
                    'id="' + anchor + '"', (directory / "result" / page).read_text()
                )

    def test_portable_controls(self):
        report = run_scenario_acceptance(ROOT, self.root / "acceptance")
        self.assertEqual(report["status"], "passed", report)
        self.assertEqual(len(report["checks"]), 8)


if __name__ == "__main__":
    unittest.main()
