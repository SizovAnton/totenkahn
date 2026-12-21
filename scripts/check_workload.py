from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from handlers.columns import Columns
from handlers.dump_analysis import analyze_dump
from handlers.evidence import import_dump
from handlers.evidence_selection import create_selection
from handlers.offline_acceptance import fixture_files
from handlers.resource_budget import ResourceLimitError
from handlers.workload import AdmissionWindow, MIB, Workload, participation, seconds
from scripts.check_live_run import run_manual_and_stop


class WorkloadTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fixture = self.root / "fixture"
        fixture_files(self.fixture)

    def test_short_commands_and_legacy_alias(self):
        for mode in ("manual", "auto"):
            for prefix in ([], ["test"]):
                result = subprocess.run(
                    [sys.executable, "-B", ROOT / "main.py", *prefix, mode, "--help"],
                    capture_output=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(("totenkahn " + mode).encode(), result.stdout)

    def test_duration_and_acceptance(self):
        now = datetime.now(timezone.utc)
        window = AdmissionWindow(now, seconds("15m"))
        self.assertTrue(window.accepts(now))
        self.assertFalse(window.accepts(now - timedelta(seconds=1)))
        self.assertFalse(window.accepts(now + timedelta(minutes=15)))
        self.assertEqual(seconds("3d"), 259200)
        for value in ("-1", "0", "0h", "-2d", "1.5m", "2w"):
            with self.assertRaises(ValueError):
                seconds(value)

    def test_manual_deadline(self):
        target = self.root / "stop"
        with patch.object(sys, "platform", "win32"), patch.object(
            sys, "stdin", Mock(isatty=lambda: True)
        ), patch.dict(sys.modules, {"msvcrt": Mock()}), patch(
            "scripts.check_live_run.time.monotonic", side_effect=[100, 160]
        ):
            self.assertEqual(run_manual_and_stop(target, Event(), 60), "duration")
        self.assertTrue(target.exists())

    def test_cpu_and_memory_recovery(self):
        policy = Workload()
        policy.cpus = policy.ceiling = 8
        with patch(
            "handlers.workload.host_sample",
            side_effect=[
                ((0, 100), 900 * MIB),
                ((5, 200), 900 * MIB),
                ((55, 300), 128 * MIB),
                ((135, 400), 800 * MIB),
            ],
        ):
            policy.check(True)
            policy.check(True)
            self.assertEqual(policy.workers, 1)
            self.assertEqual(policy.batch, 2 * MIB)
            policy.check(True)
            self.assertEqual(policy.batch, MIB // 4)
            policy.check(True)
            self.assertEqual((policy.workers, policy.batch), (8, 8 * MIB))

    def test_shared_headroom_reduces_batch_and_recovers(self):
        policy = Workload(shared_mib=100)
        with patch(
            "handlers.workload.process_rss", side_effect=[99 * MIB, 10 * MIB]
        ), patch("handlers.workload.host_sample", return_value=(None, 1024 * MIB)):
            policy.check(True)
            self.assertEqual(policy.batch, MIB // 8)
            self.assertEqual(policy.workers, 1)
            policy.check(True)
            self.assertEqual(policy.batch, 8 * MIB)
            self.assertEqual(policy.summary()["sampled_peak_rss_bytes"], 99 * MIB)
            self.assertEqual(policy.adjustments, 2)

    def test_interrupt_sqlite_and_reset_handler(self):
        import sqlite3
        from contextlib import closing
        from handlers.workload import monitored_query

        policy = Workload()
        query = "WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<50000) SELECT max(x) FROM seq"
        with closing(sqlite3.connect(":memory:")) as db:
            for failure in (
                ResourceLimitError("rss_bytes", 10, 12),
                KeyboardInterrupt(),
            ):
                with patch.object(
                    policy, "check", side_effect=failure
                ), self.assertRaises(type(failure)), monitored_query(db, policy):
                    db.execute(query).fetchone()
                self.assertEqual(db.execute(query).fetchone()[0], 50000)

    def test_quality_interrupt_preserves_partial_index(self):
        from handlers.evidence import inspect_dataset

        target = self.root / "interrupted"
        with patch("handlers.evidence.quality", side_effect=KeyboardInterrupt):
            report = import_dump(
                ROOT, self.fixture / "events.jsonl", target, profile="generic-v1"
            )
        self.assertEqual(report["status"], "interrupted")
        self.assertEqual(report["coverage"], "incomplete")
        self.assertEqual(len(inspect_dataset(target)["items"]), 3)
        with patch(
            "handlers.evidence_selection.checked_index", side_effect=KeyboardInterrupt
        ), self.assertRaises(KeyboardInterrupt):
            create_selection(target, self.root / "subset", {})
        self.assertFalse((self.root / "subset/selection.json").exists())
        self.assertEqual(
            json.loads((self.root / "subset/incomplete.json").read_text())["status"],
            "interrupted",
        )

    def test_hash_resource_stop(self):
        from handlers.evidence import file_hash

        path = self.root / "large"
        with path.open("wb") as stream:
            stream.truncate(9 * MIB)
        policy = Workload()
        with patch.object(
            policy, "check", side_effect=ResourceLimitError("elapsed_seconds", 1, 2)
        ), self.assertRaises(ResourceLimitError):
            file_hash(path, policy)

    def test_lab_no_user_quotas(self):
        policy = Workload("lab")
        self.assertEqual(policy.ceiling, min(64, policy.cpus))
        self.assertIsNone(policy.memory)
        self.assertIsNone(policy.duration)
        self.assertIsNone(policy.output_limit)
        with self.assertRaises(ValueError):
            Workload(strategy="custom")
        with self.assertRaises(ValueError):
            Workload(memory=0)
        with patch(
            "handlers.workload.process_rss", return_value=200 * MIB
        ), self.assertRaises(ResourceLimitError):
            Workload("lab", "custom", memory=100).check()

    def test_participants_and_cleanup(self):
        registry = self.root / "jobs"
        policy = Workload(registry=registry)
        policy.cpus = policy.ceiling = 8
        with patch("handlers.workload.process_rss", return_value=10 * MIB), patch(
            "handlers.workload.host_sample", return_value=(None, 1024 * MIB)
        ), participation(registry):
            with participation(registry):
                policy.check(True)
                self.assertEqual(policy.workers, 4)
            policy.check(True)
            self.assertEqual(policy.workers, 8)
        self.assertEqual(list(registry.iterdir()), [])

    def test_time_and_disk(self):
        policy = Workload(duration=60)
        with patch(
            "handlers.workload.time.monotonic", return_value=policy.started + 60
        ), self.assertRaises(ResourceLimitError):
            policy.check()
        with patch(
            "handlers.workload.shutil.disk_usage", return_value=Mock(free=31 * MIB)
        ), self.assertRaises(ResourceLimitError):
            Workload("lab").bind(self.root)

    def test_shared_budget(self):
        registry = self.root / "jobs"
        policy = Workload(strategy="custom", registry=registry, shared_mib=100)
        with participation(registry), patch(
            "handlers.workload.process_rss", return_value=60 * MIB
        ):
            policy.check(True)
            (registry / "123456789-test.job").touch()
            with self.assertRaises(ResourceLimitError):
                policy.check(True)
        self.assertEqual(policy.metrics["shared_rss"], 120 * MIB)

    def test_output_budget_before_copy(self):
        policy = Workload("lab", output_mib=1)
        policy.bind(self.root)
        with self.assertRaises(ResourceLimitError):
            policy.before_copy(MIB)

    def test_record_limit_closes_suspended_reader(self):
        from handlers.dump_readers import json_records

        readers = []

        def capture(*args, **kwargs):
            reader = json_records(*args, **kwargs)
            readers.append(reader)
            return reader

        with patch("handlers.evidence.json_records", side_effect=capture):
            result = import_dump(
                ROOT,
                self.fixture / "events.jsonl",
                self.root / "limited",
                profile="generic-v1",
                max_records=1,
            )
        self.assertEqual(result["status"], "needs_verification")
        self.assertEqual(result["counts"]["accepted"], 1)
        self.assertEqual(len(readers), 1)
        self.assertIsNone(readers[0].gi_frame)

    def test_partial_import(self):
        source = self.fixture / "events.jsonl"
        policy = Workload("lab")
        calls = 0
        original = policy.check

        def stop(force=False):
            nonlocal calls
            calls += 1
            original(force)
            if calls >= 5:
                policy.block("elapsed_seconds", 1, 2)

        with patch.object(policy, "check", side_effect=stop):
            result = import_dump(
                ROOT,
                source,
                self.root / "data",
                profile="generic-v1",
                columns=Columns("python", workload=policy),
            )
        self.assertEqual(result["status"], "needs_verification")
        self.assertEqual(result["counts"]["accepted"], 1)
        self.assertEqual(result["coverage"], "incomplete")
        self.assertTrue((self.root / "data/manifest.json").exists())

    def test_incomplete_selection_is_never_valid(self):
        dataset = self.root / "data"
        import_dump(ROOT, self.fixture / "events.jsonl", dataset, profile="generic-v1")
        policy = Workload("lab")
        original = policy.check

        def stop(force=False):
            if not force:
                policy.block("elapsed_seconds", 1, 2)
            original(force)

        with patch.object(policy, "check", side_effect=stop), self.assertRaises(
            ResourceLimitError
        ):
            create_selection(
                dataset, self.root / "select", {}, Columns("python", workload=policy)
            )
        self.assertFalse((self.root / "select/selection.json").exists())
        self.assertTrue((self.root / "select/incomplete.json").exists())

    def test_rule_groups_follow_memory_pressure(self):
        dataset = self.root / "data"
        import_dump(ROOT, self.fixture / "events.jsonl", dataset, profile="generic-v1")
        rules = self.root / "rules"
        rules.mkdir()
        for i in range(3):
            (rules / f"{i}.yaml").write_bytes(
                (self.fixture / "baseline.yaml").read_bytes()
            )
        with patch("handlers.workload.host_sample", return_value=(None, 100 * MIB)):
            report = analyze_dump(
                ROOT,
                dataset,
                self.root / "analysis",
                rules_dir=rules,
                mapping_path=self.fixture / "mapping.json",
                columns=Columns(workload=Workload()),
            )
        self.assertEqual(report["rule_groups"], [1, 1, 1])
        for item in report["rules"]:
            self.assertEqual(
                item["counts"], dict(match=1, no_match=1, insufficient_data=1)
            )

    def test_decisions_match_across_profiles(self):
        dataset = self.root / "data"
        import_dump(ROOT, self.fixture / "events.jsonl", dataset, profile="generic-v1")
        results = []
        for profile in ("production", "lab"):
            output = self.root / profile
            report = analyze_dump(
                ROOT,
                dataset,
                output,
                rule=self.fixture / "baseline.yaml",
                mapping_path=self.fixture / "mapping.json",
                columns=Columns(workload=Workload(profile)),
            )
            self.assertEqual(report["resources"]["profile"], profile)
            results.append(
                [
                    json.loads(r)
                    for r in (output / "rule-0001/events.jsonl")
                    .read_text(encoding="utf-8")
                    .splitlines()
                ]
            )
        self.assertEqual(results[0], results[1])
        self.assertEqual(len(results[0]), 3)


if __name__ == "__main__":
    unittest.main()
