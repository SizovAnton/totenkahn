import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, cast
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.capacity_acceptance import run_capacity, supervise
from handlers.resource_budget import directory_bytes, process_rss
from handlers.evidence import import_dump, verify_dataset
from handlers.evidence_recovery import recover_dump
from handlers.case_store import case_lock, create_case


class CapacityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "events.jsonl"
        self.source.write_text(
            "\n".join(
                json.dumps(
                    {
                        "timestamp": "2026-12-09T10:00:00Z",
                        "host": "fixture",
                        "event_id": "1",
                        "command_line": "echo benign",
                    }
                )
                for _ in range(3)
            ),
            encoding="utf-8",
        )

    def test_record_limit_retains_recoverable_original(self):
        dataset = self.root / "limited"
        report = import_dump(
            ROOT, self.source, dataset, profile="generic-v1", max_records=2
        )
        self.assertEqual(report["status"], "needs_verification")
        self.assertEqual(report["counts"]["accepted"], 2)
        self.assertEqual(report["resource_limit"]["resource"], "records")
        original = (dataset / report["files"][0]["stored"]).read_bytes()
        self.assertEqual(original, self.source.read_bytes())
        recovered = recover_dump(ROOT, dataset, self.root / "recovered")
        self.assertEqual(recovered["counts"]["accepted"], 3)
        self.assertEqual(verify_dataset(self.root / "recovered")["status"], "passed")

    def test_exact_record_limit_is_complete(self):
        report = import_dump(
            ROOT, self.source, self.root / "exact", profile="generic-v1", max_records=3
        )
        self.assertIn(report["status"], ("passed", "passed_with_warnings"))

    def test_source_limit_stops_before_copy(self):
        self.source.write_bytes(b" " * (1024**2 + 1))
        report = import_dump(ROOT, self.source, self.root / "limited", max_source_mib=1)
        self.assertEqual(report["status"], "needs_verification")
        self.assertEqual(report["counts"]["read"], 0)
        self.assertEqual(list((self.root / "limited/originals").iterdir()), [])

    def test_invalid_budget_creates_no_dataset(self):
        for value in (0, -1, True, 1.5):
            with self.assertRaises(ValueError):
                import_dump(ROOT, self.source, self.root / "bad", max_records=value)
        self.assertFalse((self.root / "bad").exists())

    def test_replaced_case_lock_is_not_removed(self):
        case = self.root / "case"
        create_case(case, "Fixture")
        with case_lock(case):
            (case / ".case.lock").write_text("replacement-owner")
        self.assertEqual((case / ".case.lock").read_text(), "replacement-owner")

    def test_other_process_cannot_acquire_held_case(self):
        case = self.root / "case"
        create_case(case, "Fixture")
        code = "import sys; from handlers.case_store import case_lock;\nwith case_lock(sys.argv[1]): print('unexpected access')"
        with case_lock(case):
            result = subprocess.run(
                [sys.executable, "-B", "-c", code, str(case)],
                cwd=ROOT,
                capture_output=True,
                timeout=30,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Case is busy", result.stderr)
        self.assertFalse((case / ".case.lock").exists())

    def test_measure_current_rss(self):
        self.assertGreater(process_rss(os.getpid()) or 0, 0)

    def test_disk_measurement(self):
        expected = len(self.source.read_bytes())
        self.assertEqual(directory_bytes(self.root), expected)

    def supervise(self, script, name="worker", **kwargs):
        budgets = dict(seconds=5, rss_mib=1024, output_mib=100, free_mib=1)
        budgets.update(kwargs)
        return supervise(
            [sys.executable, "-B", "-c", script], self.root / name, **budgets
        )

    def test_worker_success_and_exit_failure(self):
        passed = self.supervise("import time; time.sleep(0.5)")
        self.assertEqual(passed["status"], "passed")
        failed = self.supervise("raise SystemExit(7)", "failed")
        self.assertEqual(failed["status"], "error")
        self.assertEqual(failed["exit_code"], 7)

    def test_timeout_terminates_and_reaps_worker(self):
        result = self.supervise("import time; time.sleep(20)", seconds=0.1)
        self.assertEqual(result["status"], "resource_limited")
        self.assertIn("time_budget_seconds", result["reason"])
        self.assertIsNotNone(result["exit_code"])
        self.assertTrue((self.root / "worker/supervisor.json").exists())

    def test_output_budget_retains_diagnostics(self):
        script = "import sys,time; sys.stdout.write('x' * 2000000); sys.stdout.flush(); time.sleep(5)"
        result = self.supervise(script, output_mib=1)
        self.assertEqual(result["status"], "resource_limited")
        self.assertIn("logical_output_mib", result["reason"])
        self.assertGreater((self.root / "worker/stdout.txt").stat().st_size, 1024**2)

    def test_rss_budget_stops_worker(self):
        with patch(
            "handlers.capacity_acceptance.process_rss", return_value=2048 * 1024**2
        ):
            result = self.supervise("import time; time.sleep(5)")
        self.assertEqual(result["status"], "resource_limited")
        self.assertIn("sampled_worker_rss_mib", result["reason"])

    def test_unavailable_rss_does_not_claim_acceptance(self):
        with patch("handlers.capacity_acceptance.process_rss", return_value=None):
            result = self.supervise("import time; time.sleep(0.3)")
        self.assertEqual(result["status"], "needs_verification")

    def test_preflight_disk_reserve_prevents_worker(self):
        from types import SimpleNamespace

        with patch(
            "handlers.capacity_acceptance.shutil.disk_usage",
            return_value=SimpleNamespace(free=0),
        ), patch("handlers.capacity_acceptance.supervise") as worker:
            report = run_capacity(ROOT, self.root / "capacity", sizes=[1000])
        self.assertEqual(report["status"], "needs_verification")
        worker.assert_not_called()

    def test_invalid_sizes_and_budgets(self):
        for sizes in ([], [100], [1000, 1000], [2000, 1000], [1000001], [True]):
            with self.assertRaises(ValueError):
                run_capacity(ROOT, self.root / "bad", sizes=sizes)
        for value in (0, -1, True, None):
            with self.assertRaises(ValueError):
                run_capacity(
                    ROOT, self.root / "bad", sizes=[1000], seconds=cast(Any, value)
                )
        self.assertFalse((self.root / "bad").exists())

    def test_cli_budget_and_recovery(self):
        output = self.root / "cli-import"
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "main.py"),
                "dump",
                "import",
                str(self.source),
                "--profile",
                "generic-v1",
                "--max-records",
                "2",
                "--output-dir",
                str(output),
                "--json",
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 3, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["resource_limit"]["resource"], "records")
        self.assertEqual(report["counts"]["read"], 2)
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "main.py"),
                "dump",
                "recover",
                str(output),
                "--output-dir",
                str(self.root / "cli-recovery"),
                "--json",
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["counts"]["accepted"], 3)

    def test_existing_capacity_output_not_overwritten(self):
        with self.assertRaises(FileExistsError):
            run_capacity(ROOT, self.root, sizes=[1000])


if __name__ == "__main__":
    unittest.main(verbosity=2)
