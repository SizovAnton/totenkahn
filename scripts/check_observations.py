from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import sqlite3
import stat
from types import SimpleNamespace
from queue import Empty
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch, Mock
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from handlers.manual_sessions import Observation, dispatch
from handlers.observation_report import combined
from handlers.installation import installation_lock
from reporting.report import evaluate_manual_expectation
from scripts.check_live_run import read_messages


class ObservationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.session = Observation(self.root / "observations", str(uuid4()))
        self.session.initialize(259200)
        (self.session.folder / "rule.yaml").write_text("fixture")
        (self.session.folder / "context.json").write_text(
            json.dumps(dict(description="Test", expected_rule_match=False))
        )
        self.session.seal()
        self.epoch = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def test_status_during_worker_write(self):
        with self.session.transaction() as writer:
            writer.execute("UPDATE state SET phase='running'")
            self.assertEqual(self.session.status()["phase"], "starting")
        self.assertEqual(self.session.status()["phase"], "running")

    def test_read_only_rejects_writes(self):
        with self.session.transaction(read_only=True) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM state")

    def simulate_metadata(self, suffix, *sequence):
        target = Path(str(self.session.db) + suffix)
        original = Path.lstat
        samples = Mock(side_effect=sequence)

        def lookup(path):
            return samples() if path == target else original(path)

        with patch.object(Path, "lstat", lookup):
            self.session.status()
        return samples.call_count

    def test_disappearing_journal(self):
        zero = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=0)
        self.assertEqual(self.simulate_metadata("-journal", zero, FileNotFoundError), 2)

    def test_persistent_zero_links_rejected(self):
        zero = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=0)
        with self.assertRaisesRegex(PermissionError, "control.sqlite-wal.*links=0"):
            self.simulate_metadata("-wal", zero, zero, zero)
        with self.assertRaisesRegex(PermissionError, "control.sqlite .*links=0"):
            self.simulate_metadata("", zero)

    def test_unsafe_sidecars_rejected_before_open(self):
        zero = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=0)
        for mode, links, attrs in (
            (stat.S_IFREG, 2, 0),
            (stat.S_IFLNK, 1, 0),
            (stat.S_IFDIR, 1, 0),
            (stat.S_IFREG, 1, stat.FILE_ATTRIBUTE_REPARSE_POINT),
        ):
            unsafe = SimpleNamespace(st_mode=mode, st_nlink=links, st_file_attributes=attrs)
            with patch("sqlite3.connect") as connect:
                with self.assertRaisesRegex(PermissionError, "control.sqlite-shm"):
                    self.simulate_metadata("-shm", zero, unsafe)
                connect.assert_not_called()

    def interval(self, offset=0, reason="stop", decision="no_match", duration=60):
        s = self.session
        folder = s.folder / "segments" / str(uuid4())
        folder.mkdir(parents=True)
        report = s.folder / "reports" / (str(uuid4()) + ".json")
        report.parent.mkdir(exist_ok=True)
        channels = ["Security"]
        collection = dict(
            requested_channels=channels,
            ready_channels=channels,
            errors=[],
            status="completed",
            stop_reason=reason,
            ready_received_at=(self.epoch + timedelta(seconds=offset)).isoformat(),
            finished_at=(self.epoch + timedelta(seconds=offset + duration)).isoformat(),
        )
        metadata = dict(session_id=folder.name, mode="manual", collection=collection)
        scenario = dict(
            session_id=folder.name,
            stop_reason=reason,
            status="succeeded",
            channels=channels,
        )
        (folder / "session.json").write_text(json.dumps(metadata))
        (folder / "scenario.json").write_text(json.dumps(scenario))
        (folder / "events.json").write_text(
            '[{"channel":"Security","raw_xml":"<Event/>"}]'
        )
        (folder / "checkpoint.jsonl").write_text('{"type":"event","xml":"<Event/>"}\n')
        decisions = dict(match=0, no_match=0, insufficient_data=0, not_applicable=0)
        decisions[decision] = 1
        report.write_text(
            json.dumps(
                {
                    "Observation ID": s.id,
                    "Report ID": report.stem,
                    "Session": {"Session ID": folder.name},
                    "Session Snapshot": metadata,
                    "Rule Snapshot": {"sha256": s.snapshot()["rule.yaml"]},
                    "Decision Summary": decisions,
                    "Events Summary": {
                        "Total Events": 1,
                        "Match": decisions["match"],
                        "Unmatch": decisions["no_match"],
                        "Skipped": decisions["insufficient_data"]
                        + decisions["not_applicable"],
                    },
                }
            )
        )
        s.count = 1
        s.segment(folder, report, reason)
        return folder, report

    def stale(self):
        with self.session.transaction() as db:
            db.execute(
                "UPDATE state SET updated=?,phase='running'", (self.epoch.isoformat(),)
            )
            db.execute("CREATE TABLE progress(count INTEGER)")
            db.execute("INSERT INTO progress VALUES(17)")

    def test_complete_three_day_observation(self):
        self.interval(duration=259200)
        self.session.update("completed")
        result = combined(self.session)
        self.assertEqual(result["observed_seconds"], 259200)
        self.assertEqual(result["decision"], "no_match")
        self.assertEqual(result["expectation"]["status"], "met")
        self.assertEqual(result["status"], "passed")

    def test_pause_marks_gap_and_excludes_elapsed_time(self):
        self.interval(reason="paused")
        self.interval(offset=172860)
        self.session.update("completed")
        result = combined(self.session)
        self.assertEqual(result["gaps"][0]["seconds"], 172800)
        self.assertEqual(result["observed_seconds"], 120)
        self.assertEqual(result["decision"], "insufficient_data")
        self.assertEqual(result["status"], "needs_verification")
        self.assertEqual(result["confirmed_events"], 2)

    def test_worker_repeated_pause_resume(self):
        calls = []

        def collect(observation):
            observation.update("running")
            calls.append(observation.id)
            if len(calls) == 3:
                return "stop"
            observation.request("pause")
            return "paused"

        with patch("handlers.manual_sessions.time.sleep", side_effect=lambda _: self.session.request("resume")):
            self.session.run(collect)
        self.assertEqual(calls, [self.session.id] * 3)
        self.assertEqual(self.session.status()["phase"], "completed")

    def test_rotation_keeps_positive_evidence(self):
        self.interval(reason="rotate")
        self.interval(offset=61, decision="match")
        self.session.update("completed")
        result = combined(self.session)
        self.assertEqual(result["decision"], "match")
        self.assertEqual(result["coverage"], "incomplete")
        self.assertEqual(result["gaps"][0]["seconds"], 1)
        self.assertEqual(result["expectation"]["status"], "insufficient_data")

    def test_negative_expectation_violated(self):
        self.interval(decision="match")
        self.session.update("completed")
        self.assertEqual(combined(self.session)["status"], "failed")

    def test_partial_checkpoint_after_crash(self):
        self.stale()
        folder = self.session.folder / "segments" / str(uuid4())
        folder.mkdir(parents=True)
        (folder / "checkpoint.jsonl").write_bytes(
            b'{"type":"event","xml":"<Event/>"}\n{"type":'
        )
        self.session.recover()
        self.assertEqual(self.session.status()["events"], 0)
        self.assertTrue((folder / "collector.stop").exists())
        self.interval()
        self.session.update("completed")
        result = combined(self.session)
        self.assertEqual(result["confirmed_events"], 1)
        self.assertEqual(result["partial_segments"][0]["checkpoint_records"], 1)
        self.assertTrue(result["partial_segments"][0]["damaged"])
        self.assertEqual(result["decision"], "insufficient_data")

    def test_stale_stop_does_not_restart(self):
        self.stale()
        with self.session.transaction() as db:
            db.execute("UPDATE state SET desired='stop'")
        self.session.request("stop")
        self.assertEqual(self.session.status()["phase"], "completed")
        self.assertEqual(combined(self.session)["status"], "needs_verification")
        self.assertRaises(ValueError, self.session.recover)

    def test_worker_lock_prevents_second_writer(self):
        self.stale()
        with installation_lock(self.session.folder / "worker"):
            self.assertRaises(RuntimeError, self.session.recover)
            self.assertRaises(RuntimeError, self.session.request, "stop")

    def test_boot_change(self):
        s = Observation(self.root, str(uuid4()))
        with patch("handlers.manual_sessions.boot_time", side_effect=[1000, 2000]):
            s.initialize(100)
            self.assertEqual(s.status()["phase"], "heartbeat_overdue")

    def test_no_negative_if_empty_or_unresolved(self):
        self.session.update("completed")
        self.assertEqual(combined(self.session)["decision"], "insufficient_data")
        ctx = {
            "schema_version": 1,
            "expectation": {
                "expected_rule_match": False,
                "scope": "all_session_events",
                "rule_sha256": "a",
            },
        }
        result = evaluate_manual_expectation(
            ctx,
            {"Match": 0, "Unmatch": 1},
            rule_sha256="a",
            collection_status="completed",
            insufficient=1,
        )
        self.assertEqual(result["status"], "insufficient_data")

    def test_active_report_and_exclusive_output(self):
        self.interval()
        output = self.root / "report.json"
        args = ["report", self.session.id, "--output", str(output), "--json"]
        with patch("handlers.manual_sessions.data_root", return_value=self.root), patch(
            "handlers.manual_sessions.emit_result"
        ):
            self.assertEqual(dispatch(args, None), 3)
            self.assertEqual(
                json.loads(output.read_text())["decision"], "insufficient_data"
            )
            self.assertRaises(FileExistsError, dispatch, args, None)

    def test_startup_pending_is_not_success(self):
        from handlers.manual_sessions import spawn

        with patch("handlers.manual_sessions.subprocess.Popen") as create, patch(
            "handlers.manual_sessions.time.sleep"
        ), patch("handlers.manual_sessions.emit_result") as emit:
            create.return_value.poll.return_value = None
            self.assertEqual(spawn(ROOT, self.session), 3)
            status = emit.call_args.args[0]
            self.assertEqual(status["phase"], "starting")
            self.assertEqual(status["status"], "needs_verification")
            self.assertIn(self.session.id, status["next_action"])
            self.assertEqual(self.session.status()["phase"], "starting")

    def test_old_exit_cannot_overwrite_recovered_session(self):
        from handlers.manual_sessions import spawn

        def restart(*args, **kwargs):
            self.session.update("error", reason="First launch failed")
            self.session.recover()
            return Mock(returncode=1, poll=Mock(return_value=1))

        with patch("handlers.manual_sessions.subprocess.Popen", side_effect=restart), patch(
            "handlers.manual_sessions.emit_result"
        ):
            self.assertEqual(spawn(ROOT, self.session), 3)
        self.assertEqual(self.session.status()["phase"], "starting")

    def test_startup_exit_and_recovery(self):
        from handlers.manual_sessions import spawn

        with patch("handlers.manual_sessions.subprocess.Popen") as create, patch(
            "handlers.manual_sessions.emit_result"
        ):
            child = create.return_value
            child.poll.return_value = child.returncode = 17
            self.assertEqual(spawn(ROOT, self.session), 2)
        status = self.session.status(False)
        self.assertIn("exit 17", status["reason"])
        self.assertIn("session recover", status["next_action"])
        self.assertEqual(status["coverage"], "incomplete")
        self.session.recover()
        self.assertNotIn("reason", self.session.status(False))
        self.assertEqual(self.session.status()["coverage"], "incomplete")

    def test_failed_worker_preserves_reason_and_stop(self):
        self.session.request("stop")
        self.session.update("error", reason="telemetry_preflight: blocked")
        status = self.session.status(False)
        self.assertEqual(status["reason"], "telemetry_preflight: blocked")
        self.assertNotIn("session recover", status["next_action"])
        self.assertRaises(ValueError, self.session.recover)
        self.session.request("stop")
        self.assertEqual(self.session.status()["phase"], "completed")
        self.assertEqual(self.session.status()["coverage"], "incomplete")

    def test_tampering(self):
        folder, report = self.interval()
        self.session.update("completed")
        for path in (
            folder / "events.json",
            report,
            folder / "checkpoint.jsonl",
            self.session.folder / "rule.yaml",
        ):
            old = path.read_bytes()
            path.write_bytes(old + b" ")
            self.assertEqual(combined(self.session)["status"], "error")
            path.write_bytes(old)

    def test_overlapping_intervals(self):
        self.interval(reason="paused")
        self.interval(offset=30)
        self.session.update("completed")
        self.assertEqual(combined(self.session)["status"], "error")

    def test_collector_liveness_deadline(self):
        queue = Mock()
        queue.get.side_effect = Empty
        with patch("scripts.check_live_run.time.monotonic", side_effect=[0, 0, 61]):
            with self.assertRaisesRegex(TimeoutError, "stopped responding"):
                list(read_messages(queue, lambda: True, 1, True, self.root / "stop"))

    def test_heartbeat_gap(self):
        cancel = Event()

        def stop(_):
            self.session.request("stop")

        with patch.object(cancel, "wait", side_effect=stop), patch(
            "handlers.manual_sessions.Workload"
        ), patch("handlers.manual_sessions.time.monotonic", side_effect=[0, 0, 130]):
            self.assertEqual(self.session.wait(self.root / "stop", cancel), "stop")
        self.assertEqual(self.session.status()["coverage"], "incomplete")

    def test_collector_to_report_with_synthetic_stream(self):
        import main
        import time
        from scripts import check_live_run as live
        from unittest.mock import MagicMock
        from types import SimpleNamespace
        from handlers.file_handlers import load_configuration
        from contextlib import redirect_stdout
        import io

        s = Observation(self.root / "observations", str(uuid4()))
        s.initialize(259200)
        (s.folder / "rule.yaml").write_text(
            "title: Marker\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains: marker\n  condition: selection\n"
        )
        s.seal()
        config = load_configuration(
            ROOT / "config/default.config", self.root / "empty.json"
        )
        xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4688</EventID><Provider Name="Microsoft-Windows-Security-Auditing"/><Channel>Security</Channel><TimeCreated SystemTime="2026-01-01T10:00:00Z"/></System><EventData><Data Name="CommandLine">marker</Data></EventData></Event>'

        def stream(*args, **kwargs):
            yield json.dumps(dict(type="ready", channels=["Security"]))
            yield json.dumps(dict(type="heartbeat"))
            yield json.dumps(dict(type="event", xml=xml))
            for _ in range(500):
                if s.status(False)["phase"] == "running":
                    s.request("stop")
                    break
                time.sleep(0.01)
            for _ in range(500):
                if kwargs["observation_stop"].exists():
                    return
                time.sleep(0.01)
            self.fail("Stop was not acknowledged")

        proc = MagicMock()
        proc.__enter__.return_value = proc
        proc.wait.return_value = 0
        proc.poll.return_value = 0
        with (
            patch.object(main, "runtime_config", return_value=config),
            patch.object(
                main, "telemetry_requirements", return_value={"channels": ["Security"]}
            ),
            patch.object(live, "runtime_config", return_value=config),
            patch.object(live, "inspect_telemetry", return_value={"status": "passed"}) as probe,
            patch.object(live.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True),
            patch.object(
                live, "sys", SimpleNamespace(platform="win32", stderr=sys.stderr)
            ),
            patch.object(live, "powershell", return_value="fixture"),
            patch.object(live, "collector_lines", side_effect=stream),
            patch.object(live.subprocess, "Popen", return_value=proc) as launch,
            redirect_stdout(io.StringIO()),
        ):
            s.run(main.main)
        self.assertTrue(probe.call_args.kwargs["background"])
        self.assertEqual(launch.call_args.kwargs["creationflags"], 0x08000000)
        result = combined(s)
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(result["decision"], "match")
