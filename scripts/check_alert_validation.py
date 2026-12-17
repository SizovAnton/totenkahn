import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.alert_acceptance import fixtures, controls, response, run_alert_acceptance
from handlers.alert_validation import (
    evaluate_alerts,
    run_alert_validation,
    validate_contract,
)


class AlertValidationTests(unittest.TestCase):
    def test_decision_controls(self):
        for name, inputs, outcome in controls():
            with self.subTest(name=name):
                self.assertEqual(evaluate_alerts(*inputs)["outcome"], outcome)

    def test_quoted_marker_is_supported(self):
        spec, events, alerts = fixtures()
        events["hits"]["hits"][0]["fields"]["process.command_line"] = [
            'cmd.exe /d /c "echo ' + spec["marker"] + '"'
        ]
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"], "alert_confirmed"
        )

    def test_missing_alert_identity_is_unknown(self):
        spec, events, alerts = fixtures()
        del alerts["hits"]["hits"][0]["_id"]
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
        )

    def test_source_reference_not_time_only(self):
        spec, events, alerts = fixtures()
        alerts["hits"]["hits"][0]["fields"]["kibana.alert.ancestors.index"] = [
            "another-index"
        ]
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"],
            "alert_not_found_in_selection",
        )

    def test_ambiguous_marker_event_not_arbitrarily_selected(self):
        spec, events, alerts = fixtures()
        rows = events["hits"]["hits"]
        rows.append(copy.deepcopy(rows[0]))
        rows[1]["_id"] = "event-b"
        events = response(rows)
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
        )

    def test_host_id_array_unknown(self):
        spec, events, alerts = fixtures()
        events["hits"]["hits"][0]["fields"]["host.id"] = ["stable-host-a", "other"]
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
        )

    def test_partial_search_never_negative(self):
        for key, value in [
            ("timed_out", True),
            ("terminated_early", True),
            ("is_partial", True),
            ("_clusters", {}),
        ]:
            spec, events, _ = fixtures()
            alerts = response([])
            alerts[key] = value
            self.assertEqual(
                evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
            )

    def test_failed_shard_never_negative(self):
        spec, events, _ = fixtures()
        alerts = response([])
        alerts["_shards"]["failed"] = 1
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
        )

    def test_valid_witness_with_partial_coverage_is_qualified(self):
        spec, events, alerts = fixtures()
        alerts["timed_out"] = True
        result = evaluate_alerts(spec, events, alerts)
        self.assertEqual(result["outcome"], "alert_confirmed")
        self.assertEqual(result["status"], "passed_with_warnings")

    def test_declarations_required_for_negative(self):
        for key in ("scope_reviewed", "rule_execution_reviewed"):
            spec, events, _ = fixtures()
            spec[key] = False
            self.assertEqual(
                evaluate_alerts(spec, events, response([]))["outcome"],
                "insufficient_data",
            )

    def test_contract_rejects_bad_time_and_types(self):
        for key, value in [
            ("action_start", "2026-12-08T10:00:00"),
            ("action_end", "2026-12-07T10:00:00Z"),
            ("observation_deadline", "2026-12-10T10:00:00Z"),
            ("scope_reviewed", "true"),
            ("schema_version", True),
            ("marker", "short"),
        ]:
            spec, _, _ = fixtures()
            spec[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_contract(spec)

    def test_missing_alert_fields_are_unknown(self):
        for key in (
            "host.id",
            "kibana.alert.rule.type",
            "kibana.alert.original_time",
            "@timestamp",
        ):
            spec, events, alerts = fixtures()
            del alerts["hits"]["hits"][0]["fields"][key]
            self.assertEqual(
                evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
            )

    def test_non_query_rule_is_unsupported(self):
        spec, events, alerts = fixtures()
        alerts["hits"]["hits"][0]["fields"]["kibana.alert.rule.type"] = ["eql"]
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
        )

    def test_marker_substring_is_not_identity(self):
        spec, events, alerts = fixtures()
        events["hits"]["hits"][0]["fields"]["process.command_line"][0] += "_OTHER"
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
        )

    def test_nested_source_and_grouped_ancestry(self):
        spec, events, alerts = fixtures()
        event = events["hits"]["hits"][0]
        fields = event.pop("fields")
        event["_source"] = {
            "@timestamp": fields["@timestamp"][0],
            "host": {"id": fields["host.id"][0]},
            "event": {"dataset": "endpoint.events.process"},
            "process": {"command_line": fields["process.command_line"][0]},
        }
        fields = alerts["hits"]["hits"][0]["fields"]
        del fields["kibana.alert.ancestors.id"]
        del fields["kibana.alert.ancestors.index"]
        fields["kibana.alert.ancestors"] = [
            {"id": [event["_id"]], "index": [event["_index"]]}
        ]
        self.assertEqual(
            evaluate_alerts(spec, events, alerts)["outcome"], "alert_confirmed"
        )

    def test_snapshots_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = [
                root / name for name in ("contract.json", "events.json", "alerts.json")
            ]
            for path, data in zip(paths, fixtures()):
                path.write_text(json.dumps(data), encoding="utf-8")
            result = run_alert_validation(paths[0], paths[1], paths[2], root / "result")
            self.assertEqual(result["outcome"], "alert_confirmed")
            for path in paths:
                self.assertEqual(
                    (root / "result/originals" / path.name).read_bytes(),
                    path.read_bytes(),
                )
                self.assertEqual(
                    result["provenance"][path.name]["sha256"],
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                )
            self.assertIn(
                "exact source reference",
                (root / "result/report.html").read_text(encoding="utf-8"),
            )
            with self.assertRaises(FileExistsError):
                run_alert_validation(paths[0], paths[1], paths[2], root / "result")

    def test_malformed_json_preserves_error_artifact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "bad.json"
            path.write_text('{"a":1,"a":2}', encoding="utf-8")
            result = run_alert_validation(path, path, path, root / "out")
            self.assertEqual(result["status"], "error")
            self.assertTrue((root / "out/originals/contract.json").exists())

    def test_cli_and_acceptance(self):
        with tempfile.TemporaryDirectory() as temp:
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "main.py"),
                    "self-test",
                    "alerts",
                    "--output-dir",
                    str(Path(temp) / "out"),
                    "--json",
                ],
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(
                result.returncode, 0, result.stderr.decode(errors="replace")
            )
            report = json.loads(result.stdout)
            self.assertEqual(len(report["checks"]), 12)


if __name__ == "__main__":
    unittest.main()
