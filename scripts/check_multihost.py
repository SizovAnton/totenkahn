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
from handlers.case_assessment import assess_case, validate_contract
from handlers.case_store import add_dataset, create_case, export_case, verify_case
from handlers.evidence import import_dump, normalize, PROFILES, file_hash


class MultiHostTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="totenkahn-multihost-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.case = self.root / "case"
        create_case(self.case, "Two hosts, controlled fixture")
        self.events = [self.event("a"), self.event("b")]
        self.attach(self.events, "processes")
        self.contract = self.contract_value()

    def event(self, host, **values):
        return {
            "timestamp": "2026-12-07T10:00:00Z",
            "host": "server." + host + ".example",
            "host_id": "host-" + host,
            "event_id": "1",
            "native_record_id": "7",
            "channel": "Sysmon",
            "provider": "Sysmon",
            "process_id": 42,
            "process_entity_id": "process-" + host,
            "user": "alice",
            "user_domain": host,
            "command_line": "example.exe --" + host,
            **values,
        }

    def attach(self, events, label):
        source = self.root / (label + ".jsonl")
        source.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
        dataset = self.root / (label + "-dataset")
        import_dump(ROOT, source, dataset, profile="generic-v2")
        return add_dataset(self.case, dataset, label=label)

    def contract_value(self):
        return {
            "schema_version": 1,
            "author": "Fixture engineer",
            "hosts": [
                {
                    "id": h,
                    "selectors": [
                        {
                            "attachment": "processes",
                            "fields": {"host_id": "host-" + h},
                            "evidence": "Synthetic inventory",
                        }
                    ],
                    "clock": {
                        "offset_seconds": 0,
                        "uncertainty_seconds": 1,
                        "evidence": "Synthetic clock, not a real measurement",
                    },
                }
                for h in ("a", "b")
            ],
            "collections": [
                {
                    "attachment": "processes",
                    "source": "fixture-installation",
                    "query": "two fixture process events",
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

    def assess(self, contract=True):
        output = self.root / ("report-" + str(len(list(self.root.glob("report-*")))))
        path = self.root / "collection.json"
        path.write_text(json.dumps(self.contract), encoding="utf-8")
        report = assess_case(self.case, output, path if contract else None)
        records = [
            json.loads(line)
            for line in (output / "records.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        return report, records, output

    def test_scoped_host_and_process_identity_no_pid_merge(self):
        report, records, output = self.assess()
        self.assertEqual(report["status"], "passed", report)
        self.assertEqual([r["host_identity"]["host_id"] for r in records], ["a", "b"])
        self.assertNotEqual(
            records[0]["process_identity"]["key"], records[1]["process_identity"]["key"]
        )
        self.assertEqual(
            records[0]["time"]["earliest_utc"], "2026-12-07T09:59:59.000000+00:00"
        )
        self.assertIn("source_sha256", records[0]["reference"])
        self.assertIn("mapping", records[0])
        self.assertTrue((output / "report.html").is_file())

    def test_no_contract_does_not_claim_coverage(self):
        report, records, _ = self.assess(False)
        self.assertEqual(report["status"], "needs_verification")
        self.assertEqual(report["counts"]["unresolved_host"], 2)
        self.assertIn("collection_contract_missing", report["issues"])
        self.assertIsNone(records[0]["process_identity"]["key"])

    def test_short_name_does_not_match_fqdn(self):
        self.contract["hosts"][0]["selectors"][0]["fields"] = {"host": "server"}
        report, records, _ = self.assess()
        self.assertEqual(report["counts"]["unresolved_host"], 1)
        self.assertEqual(report["collections"][0]["missing_hosts"], ["a"])

    def test_ambiguous_selectors_do_not_pick_first_host(self):
        self.contract["hosts"][1]["selectors"].append(
            copy.deepcopy(self.contract["hosts"][0]["selectors"][0])
        )
        report, records, _ = self.assess()
        self.assertEqual(report["counts"]["ambiguous_host"], 1)
        self.assertIsNone(records[0]["host_identity"]["host_id"])

    def test_clock_unknown_does_not_become_zero(self):
        self.contract["hosts"][0].pop("clock")
        report, records, _ = self.assess()
        self.assertEqual(report["counts"]["unverified_clock"], 1)
        self.assertIsNone(records[0]["time"]["earliest_utc"])
        self.assertEqual(report["status"], "needs_verification")

    def test_collection_limits_errors_counts_are_explicit(self):
        collection = self.contract["collections"][0]
        collection.update(
            record_limit=2,
            reported_total=3,
            export_complete=False,
            errors=["pagination stopped"],
        )
        report, _, _ = self.assess()
        self.assertEqual(
            set(report["collections"][0]["issues"]),
            {
                "record_limit_reached",
                "source_total_differs_from_imported_count",
                "export_completeness_unverified",
                "source_reported_errors",
            },
        )

    def test_repeat_export_is_retained_and_identified(self):
        self.attach(self.events, "repeat")
        for host in self.contract["hosts"]:
            selector = copy.deepcopy(host["selectors"][0])
            selector["attachment"] = "repeat"
            host["selectors"].append(selector)
        collection = copy.deepcopy(self.contract["collections"][0])
        collection["attachment"] = "repeat"
        self.contract["collections"].append(collection)
        report, records, _ = self.assess()
        self.assertEqual(len(records), 4)
        self.assertEqual(report["status"], "needs_verification")
        for duplicate in report["duplicates"]:
            self.assertEqual(duplicate["groups"], 2)
            self.assertEqual(duplicate["additional_occurrences"], 2)
            self.assertEqual(duplicate["conflicting_content_groups"], 0)
        self.assertEqual(verify_case(self.case)["events"], 4)

    def test_native_id_conflict_is_reviewed_not_dropped(self):
        self.attach([self.event("a", command_line="different.exe")], "changed")
        selector = copy.deepcopy(self.contract["hosts"][0]["selectors"][0])
        selector["attachment"] = "changed"
        self.contract["hosts"][0]["selectors"].append(selector)
        collection = copy.deepcopy(self.contract["collections"][0])
        collection.update(attachment="changed", expected_hosts=["a"], reported_total=1)
        self.contract["collections"].append(collection)
        report, records, _ = self.assess()
        self.assertEqual(len(records), 3)
        self.assertEqual(report["duplicates"][2]["conflicting_content_groups"], 1)

    def test_namespace_separates_native_record_ids(self):
        self.attach([self.event("a", command_line="different.exe")], "different-source")
        selector = copy.deepcopy(self.contract["hosts"][0]["selectors"][0])
        selector["attachment"] = "different-source"
        self.contract["hosts"][0]["selectors"].append(selector)
        collection = copy.deepcopy(self.contract["collections"][0])
        collection.update(
            attachment="different-source",
            source="other-installation",
            expected_hosts=["a"],
            reported_total=1,
        )
        self.contract["collections"].append(collection)
        report, _, _ = self.assess()
        self.assertEqual(report["duplicates"][2]["groups"], 0)

    def test_contract_rejects_bad_time_and_fields(self):
        for mutation in (
            lambda c: c.update(unknown=True),
            lambda c: c["collections"][0].update(start="2026-12-07"),
            lambda c: c["hosts"][0]["clock"].update(uncertainty_seconds=-1),
            lambda c: c["collections"][0].update(reported_total=True),
        ):
            value = copy.deepcopy(self.contract)
            mutation(value)
            with self.assertRaises(ValueError):
                validate_contract(value, {"processes"})

    def test_assessment_is_read_only_and_output_cannot_overwrite(self):
        before = {str(p): file_hash(p) for p in self.case.rglob("*") if p.is_file()}
        _, _, output = self.assess()
        after = {str(p): file_hash(p) for p in self.case.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        with self.assertRaises(FileExistsError):
            assess_case(self.case, output)
        with self.assertRaises(ValueError):
            assess_case(self.case, self.case / "assessment")

    def test_tampered_case_refused_before_analysis(self):
        index = next(self.case.rglob("index.sqlite"))
        with index.open("ab") as stream:
            stream.write(b"tamper")
        with self.assertRaises(ValueError):
            self.assess()

    def test_old_profile_unchanged_and_discover_v2_trace(self):
        self.assertNotIn("host_id", PROFILES["generic-v1"]["mappings"])
        self.assertNotIn("host_id", PROFILES["elastic-discover-v1"]["mappings"])
        record = {
            "_index": "logs-fixture",
            "_id": "1",
            "fields": {
                "host.id": ["a"],
                "host.name": ["same"],
                "process.entity_id": ["entity"],
                "@timestamp": ["2026-12-07T10:00:00Z"],
            },
        }
        value, mapping, _ = normalize(record, PROFILES["elastic-discover-v2"])
        self.assertEqual(value["host_id"], "a")
        self.assertEqual(mapping["host_id"]["original_value"], ["a"])
        record["fields"]["host.id"] = ["a", "b"]
        value, mapping, warnings = normalize(record, PROFILES["elastic-discover-v2"])
        self.assertIsNone(value["host_id"])
        self.assertIn("ambiguous_discover_host_id", warnings)

    def test_cli_writes_reports_and_returns_review_exit(self):
        process = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "main.py"),
                "case",
                "assess",
                str(self.case),
                "--output-dir",
                str(self.root / "cli"),
                "--json",
            ],
            cwd=ROOT,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(process.returncode, 3, process.stderr)
        result = json.loads(process.stdout)
        self.assertEqual(result["status"], "needs_verification")
        self.assertTrue(Path(result["html"]).is_file())

    def test_selftest_runs_all_six_controls(self):
        from handlers.multihost_acceptance import run_multihost

        result = run_multihost(ROOT, self.root / "selftest")
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(len(result["checks"]), 6)
        self.assertEqual(result["atomic_tests_executed"], 0)

    def test_same_declared_host_with_conflicting_ids_requires_review(self):
        self.contract["hosts"][0]["selectors"].append(
            copy.deepcopy(self.contract["hosts"][1]["selectors"][0])
        )
        self.contract["hosts"] = self.contract["hosts"][:1]
        self.contract["collections"][0]["expected_hosts"] = ["a"]
        report, _, _ = self.assess()
        self.assertEqual(report["status"], "needs_verification")
        self.assertEqual(
            report["identity_conflicts"][0]["observed_stable_ids"], ["host-a", "host-b"]
        )

    def test_pid_without_entity_id_is_unresolved(self):
        from handlers.case_assessment import process_identity

        result = process_identity({"process_id": 42}, {}, "a", "source")
        self.assertEqual(result["status"], "unresolved")
        self.assertIsNone(result["key"])

    def test_mapping_conflict_prevents_host_resolution(self):
        from handlers.case_assessment import resolve_host

        event = self.event("a")
        result = resolve_host(
            event, {"host_id": {"state": "conflict"}}, "processes", self.contract
        )
        self.assertEqual(result["status"], "unresolved")

    def test_offset_is_subtracted_without_changing_original_time(self):
        self.contract["hosts"][0]["clock"].update(
            offset_seconds=2, uncertainty_seconds=0.5
        )
        _, records, _ = self.assess()
        self.assertEqual(
            records[0]["event"]["time_utc"], "2026-12-07T10:00:00.000000+00:00"
        )
        self.assertEqual(
            records[0]["time"]["earliest_utc"], "2026-12-07T09:59:57.500000+00:00"
        )
        self.assertEqual(
            records[0]["time"]["latest_utc"], "2026-12-07T09:59:58.500000+00:00"
        )

    def test_html_escapes_untrusted_names(self):
        self.contract["hosts"][0]["selectors"][0][
            "evidence"
        ] = "<script>alert(1)</script>"
        _, _, output = self.assess()
        for path in output.glob("*.html"):
            self.assertNotIn(
                "<script>alert(1)</script>", path.read_text(encoding="utf-8")
            )
        self.assertTrue((output / "records-0001.html").exists())

    def test_outside_window_is_explicit(self):
        self.contract["collections"][0].update(
            start="2026-12-07T11:00:00Z", end="2026-12-07T12:00:00Z"
        )
        report, records, _ = self.assess()
        self.assertEqual(report["counts"]["outside_window"], 2)
        self.assertIn("outside_declared_export_window", records[0]["issues"])

    def test_interruption_retains_incomplete_report(self):
        with patch(
            "handlers.case_assessment.selected_rows", side_effect=KeyboardInterrupt
        ):
            report, _, output = self.assess()
        self.assertEqual(report["status"], "interrupted")
        self.assertTrue((output / "report.json").exists())
        self.assertFalse((self.case / ".case.lock").exists())

    def test_entire_missing_host_export_is_incomplete_not_schema_error(self):
        missing = copy.deepcopy(self.contract["collections"][0])
        missing.update(
            attachment="host-c-export", expected_hosts=["c"], reported_total=None
        )
        self.contract["collections"].append(missing)
        self.contract["hosts"].append(
            {
                "id": "c",
                "selectors": [
                    {
                        "attachment": "host-c-export",
                        "fields": {"host_id": "host-c"},
                        "evidence": "Expected inventory host",
                    }
                ],
            }
        )
        report, records, _ = self.assess()
        self.assertEqual(report["status"], "needs_verification")
        absent = next(
            c for c in report["collections"] if c["attachment"] == "host-c-export"
        )
        self.assertEqual(absent["issues"], ["attachment_missing"])
        self.assertEqual(absent["missing_hosts"], ["c"])
        self.assertEqual(len(records), 2)


if __name__ == "__main__":
    unittest.main()
