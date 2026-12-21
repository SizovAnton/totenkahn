import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, cast
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.capacity_acceptance import run_capacity, supervise
from handlers import process_control
from handlers.resource_budget import directory_bytes, process_rss
from handlers.evidence import import_dump, verify_dataset
from handlers.evidence_recovery import recover_dump
from handlers.case_store import case_lock, create_case


class CapacityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(process_control.retry_sharing_violation, temporary.cleanup)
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
        self.assertEqual(recovered["recovery"]["reused_rows"], 2)
        self.assertEqual(recovered["counts"]["accepted"], 3)
        self.assertEqual(verify_dataset(self.root / "recovered")["status"], "passed")

    def test_checkpoint_mismatch_restarts_from_original(self):
        import sqlite3
        from contextlib import closing

        old = self.root / "limited"
        import_dump(ROOT, self.source, old, profile="generic-v1", max_records=2)
        with closing(sqlite3.connect(old / "index.sqlite")) as db:
            db.execute("UPDATE event_rows SET raw='changed' WHERE row_id=1")
            db.commit()
        snapshot = (old / "index.sqlite").read_bytes()
        new = self.root / "restarted"
        result = recover_dump(ROOT, old, new)
        self.assertNotIn("reused_rows", result["recovery"])
        self.assertEqual(result["counts"]["accepted"], 3)
        self.assertEqual(verify_dataset(new)["status"], "passed")
        self.assertEqual((old / "index.sqlite").read_bytes(), snapshot)

    def test_recover_committed_prefix_after_abrupt_stop(self):
        from handlers.evidence import read_index

        old, new = self.root / "limited", self.root / "recovered"
        self.source.write_text((self.source.read_text() + "\n\n") * 170)
        report = import_dump(ROOT, self.source, old, profile="generic-v1", max_records=500)
        report["status"] = "importing"
        report.pop("index_sha256", None)
        (old / "manifest.json").write_text(json.dumps(report))
        result = recover_dump(ROOT, old, new)
        self.assertEqual(result["recovery"]["reused_rows"], 500)
        self.assertEqual(result["counts"], dict(read=510, accepted=510, rejected=0))
        self.assertEqual(verify_dataset(new)["status"], "passed")
        db, _ = read_index(new)
        self.addCleanup(db.close)
        self.assertEqual(db.execute(
            "SELECT count(distinct locator), count(distinct event_id) FROM events"
        ).fetchone(), (510, 510))
        self.assertLess(db.execute(
            "SELECT count(*) FROM event_rows WHERE raw IS NOT NULL"
        ).fetchone()[0], 10)

    def test_low_disk_before_write_does_not_count_pending_rows(self):
        from types import SimpleNamespace
        with patch("handlers.evidence.shutil.disk_usage", side_effect=[
            SimpleNamespace(free=100 << 20), SimpleNamespace(free=32 << 20)
        ]):
            result = import_dump(ROOT, self.source, self.root / "small", profile="generic-v1")
        self.assertEqual(result["status"], "needs_verification")
        self.assertEqual(result["resource_limit"]["resource"], "minimum_free_disk_bytes")
        self.assertEqual(result["counts"]["accepted"], 0)

    def test_interrupted_recovery_can_resume_again(self):
        def interrupt(message):
            if "1000 records read" in message:
                raise KeyboardInterrupt

        self.source.write_text((self.source.read_text() + "\n") * 334)
        old, middle, final = (self.root / name for name in ("old", "middle", "final"))
        import_dump(ROOT, self.source, old, profile="generic-v1", max_records=501)
        result = recover_dump(ROOT, old, middle, progress=interrupt)
        self.assertEqual(result["status"], "interrupted")
        self.assertEqual(result["recovery"]["reused_rows"], 501)
        self.assertEqual(result["counts"]["accepted"], 1000)
        self.assertEqual(verify_dataset(middle)["status"], "failed")
        result = recover_dump(ROOT, middle, final)
        self.assertEqual(result["recovery"]["reused_rows"], 1000)
        self.assertEqual(result["counts"]["accepted"], 1002)
        self.assertEqual(verify_dataset(final)["status"], "passed")

    def test_recovery_reindexes_gzip_and_rejected_lines(self):
        import gzip

        raw = self.source.read_bytes() + b"\n"
        for name, data, rejected in (
            ("sample.jsonl.gz", gzip.compress(raw), 0),
            ("sample.ndjson", b"broken\n" + raw, 1),
        ):
            with self.subTest(name=name):
                source = self.root / name
                source.write_bytes(data)
                old = self.root / (name + "-limited")
                new = self.root / (name + "-recovered")
                import_dump(ROOT, source, old, profile="generic-v1", max_records=2)
                result = recover_dump(ROOT, old, new)
                self.assertNotIn("reused_rows", result["recovery"])
                self.assertEqual(result["counts"]["accepted"], 3)
                self.assertEqual(result["counts"]["rejected"], rejected)
                self.assertEqual(verify_dataset(new)["status"], "passed")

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

    def test_transient_log_lock(self):
        for code in (32, 33):
            locked = PermissionError("locked")
            setattr(locked, "winerror", code)
            cleanup = Mock(side_effect=[locked, locked, None])
            with patch("handlers.process_control.time.sleep") as wait:
                process_control.retry_sharing_violation(cleanup)
            self.assertEqual(wait.call_count, 2)
            self.assertEqual(cleanup.call_count, 3)

    def test_persistent_log_lock(self):
        for code, attempts in ((32, 7), (33, 7), (5, 1)):
            locked = PermissionError("locked")
            setattr(locked, "winerror", code)
            cleanup = Mock(side_effect=locked)
            with patch("handlers.process_control.time.sleep") as wait:
                with self.assertRaises(PermissionError) as error:
                    process_control.retry_sharing_violation(cleanup)
            self.assertIs(error.exception, locked)
            self.assertEqual(wait.call_count, attempts - 1)
            self.assertEqual(cleanup.call_count, attempts)

    def test_tree_stop_failure_is_visible(self):
        process = Mock(pid=123)
        process.poll.return_value = None
        with (
            patch.object(process_control.sys, "platform", "win32"),
            patch.object(process_control.subprocess, "run", return_value=Mock(returncode=1)),
        ):
            with self.assertRaisesRegex(RuntimeError, "tree termination"):
                process_control.finish_worker(process)
        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=15)

    def test_worker_logs_closed_before_reap(self):
        handles = []
        popen = subprocess.Popen

        def start(*args, **kwargs):
            handles.extend([kwargs["stdout"], kwargs["stderr"]])
            return popen(*args, **kwargs)

        def finish(proc, *logs):
            self.assertTrue(all(stream.closed for stream in handles))
            return process_control.finish_worker(proc, *logs)

        with (
            patch("handlers.capacity_acceptance.subprocess.Popen", side_effect=start),
            patch("handlers.capacity_acceptance.finish_worker", side_effect=finish) as stop,
        ):
            result = self.supervise("import sys; print('kept', file=sys.stderr)")
        stop.assert_called_once()
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual((self.root / "worker/stderr.txt").read_text().strip(), "kept")

    def test_stop_error_preserves_diagnostics(self):
        with patch("handlers.capacity_acceptance.finish_worker", side_effect=RuntimeError("locked log")):
            result = self.supervise("pass")
        self.assertEqual(result["status"], "error")
        self.assertIn("locked log", result["reason"])
        self.assertEqual(json.loads((self.root / "worker/supervisor.json").read_bytes()), result)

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
