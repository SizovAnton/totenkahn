import os
from pathlib import Path
import secrets
import sys
import tempfile
from threading import Event
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from handlers.fleet import Fleet, LEASE, tag
from handlers.fleet_cli import parser
from handlers.fleet_worker import approve, inventory, poll, task_path
from handlers.manual_sessions import Observation
from handlers.evidence import import_dump
from handlers.offline_acceptance import fixture_files


class Local:
    def __init__(self, store, node, key, pin):
        self.store, self.node, self.key, self.pin = store, node, key, pin

    def request(self, body):
        body = dict(body, sent=int(time.time()), nonce=str(uuid4()))
        return dict(node=self.node, body=body, mac=tag(self.key, "request", body))

    def __call__(self, body):
        return self.store.exchange(self.request(body), self.pin)["body"]

    def take(self):
        return self({"action": "poll", "inventory": inventory(self.node)})

    def update(self, task, action="heartbeat", **extra):
        return self(
            dict(
                action=action,
                task_id=task["task_id"],
                attempt_id=task["attempt_id"],
                **extra,
            )
        )


class FleetTests(unittest.TestCase):
    def test_short_certificate_warning(self):
        from handlers.fleet_certificates import validity

        with patch("time.time", return_value=1000):
            self.assertEqual(validity(500, 4600)["validity"], "expiring")
            self.assertEqual(validity(500, 4600, warn_before=3599)["validity"], "valid")
            self.assertEqual(
                validity(500, 4600, warn_before=3600)["validity"], "expiring"
            )
            self.assertEqual(validity(500, 1000, warn_before=1)["validity"], "expired")
            self.assertEqual(
                validity(1100, 1200, warn_before=500)["validity"], "not_yet_valid"
            )

    def test_warning_settings(self):
        from handlers.fleet_cli import dispatch

        self.store.rotate("a", self.a.pin, self.replacement())
        with patch("handlers.fleet_cli.Fleet", return_value=self.store), patch(
            "handlers.fleet_cli.emit_result"
        ) as emit, patch.dict(os.environ, TOTENKAHN_CERT_WARN_BEFORE="30m"):
            dispatch(ROOT, ["inventory"])
            cert = emit.call_args.args[0]["inventory"][0]["certificate"]
            self.assertEqual(cert["warning_seconds"], 1800)
            self.assertEqual(cert["validity"], "valid")
            dispatch(ROOT, ["inventory", "--warn-before", "2h"])
            self.assertEqual(
                emit.call_args.args[0]["inventory"][0]["certificate"]["validity"],
                "expiring",
            )
            os.environ["TOTENKAHN_CERT_WARN_BEFORE"] = "0"
            self.assertRaises(ValueError, dispatch, ROOT, ["inventory"])
            dispatch(ROOT, ["inventory", "--warn-before", "7d"])

    def replacement(self):
        return dict(
            fingerprint="c" * 64, start=time.time() - 60, end=time.time() + 3600
        )

    def test_retired_certificate_never_reused(self):
        cert = self.replacement()
        self.store.rotate("a", self.a.pin, cert)
        self.assertRaises(PermissionError, self.a.take)
        old = self.a.pin
        self.a.pin = cert["fingerprint"]
        self.assertEqual(self.a.take()["state"], "idle")
        self.assertRaises(
            ValueError, self.store.rotate, "a", self.a.pin, dict(cert, fingerprint=old)
        )
        key = self.root / "new-key"
        key.write_bytes(secrets.token_bytes(32))
        key.chmod(0o600)
        self.assertRaises(ValueError, self.store.register, "other", old, key)
        self.assertEqual(
            self.store.view("inventory")[0]["certificate"]["validity"], "expiring"
        )
        self.store.revoke("a")
        self.assertRaises(
            PermissionError,
            self.store.rotate,
            "a",
            self.a.pin,
            dict(cert, fingerprint="d" * 64),
        )

    def test_rotation_fails_closed(self):
        cert = self.replacement()
        self.assertRaises(
            ValueError,
            self.store.rotate,
            "a",
            self.a.pin,
            dict(cert, end=time.time() - 1),
        )
        self.assertRaises(
            ValueError,
            self.store.rotate,
            "a",
            self.a.pin,
            dict(cert, start=time.time() + 60),
        )
        self.assertRaises(PermissionError, self.store.rotate, "a", self.b.pin, cert)
        self.assertRaises(
            ValueError,
            self.store.rotate,
            "a",
            self.a.pin,
            dict(cert, fingerprint=self.b.pin),
        )
        self.submit()
        self.a.take()
        self.assertRaises(ValueError, self.store.rotate, "a", self.a.pin, cert)
        self.assertEqual(self.store.view("inventory")[0]["fingerprint"], self.a.pin)

    def test_expired_node_not_online(self):
        cert = self.replacement()
        self.store.rotate("a", self.a.pin, cert)
        self.a.pin = cert["fingerprint"]
        self.a.take()
        with patch("time.time", return_value=cert["end"]):
            node = self.store.view("inventory")[0]
            self.assertFalse(node["online"])
            self.assertEqual(node["health"], "expired")
            self.assertRaises(PermissionError, self.submit)
            self.assertRaises(PermissionError, self.a.take)

    def test_large_inventory_is_atomic(self):
        from handlers.fleet_worker import next_offer

        profiles = {f"p{i}": ["verify", "analyze"] for i in range(520)}
        info = dict(system="linux", cpus=8, profiles=profiles)
        self.a.take()
        saved = self.store.view("inventory")[0]["inventory"]
        task = self.submit()

        def interrupted(body):
            if body.get("offset") == 128:
                raise ConnectionError
            return self.a(body)

        from unittest.mock import Mock

        client = Mock(node="a", side_effect=interrupted)
        with patch("handlers.fleet_worker.inventory", return_value=info):
            self.assertRaises(ConnectionError, next_offer, client)
            self.assertEqual(self.store.view("inventory")[0]["inventory"], saved)
            self.assertEqual(self.store.view("status")[0]["state"], "queued")
            self.assertEqual(next_offer(self.a)["task"], task)
        self.assertEqual(self.store.view("inventory")[0]["profile_count"], 520)
        self.assertEqual(self.store.view("inventory")[0]["inventory"], info)

    def test_cross_node_inventory_rejected(self):
        batch = str(uuid4())
        body = dict(
            action="inventory_page",
            offset=0,
            batch=batch,
            profiles={"test": ["verify"]},
        )
        self.a(body)
        self.assertRaises(ValueError, self.b, dict(body, offset=1))
        self.assertRaises(ValueError, self.a, dict(body, offset=1))
        self.assertRaises(
            ValueError,
            self.a,
            dict(
                action="poll",
                inventory=inventory("a"),
                batch=batch,
                profiles_sha256="0" * 64,
            ),
        )
        self.assertIsNone(self.store.view("inventory")[0]["inventory"])

    def test_probe_does_not_consume_task(self):
        self.submit()
        self.assertEqual(self.a(dict(action="probe"))["state"], "authenticated")
        self.assertFalse(self.store.view("inventory")[0]["online"])
        self.assertEqual(self.store.view("status")[0]["state"], "queued")

    def test_transient_heartbeat_retries_only_network_errors(self):
        from handlers.fleet_worker import heartbeat
        from unittest.mock import Mock
        import socket, ssl

        with patch("handlers.fleet_worker.time.sleep") as sleep:
            client = Mock(
                side_effect=[
                    socket.gaierror(socket.EAI_AGAIN, "DNS"),
                    ConnectionResetError(),
                    {"state": "accepted"},
                ]
            )
            self.assertEqual(heartbeat(client, {}, time.monotonic() + 60), "accepted")
            self.assertEqual(sleep.call_count, 2)
            for exc in (
                PermissionError(),
                ssl.SSLCertVerificationError(),
                FileNotFoundError(),
            ):
                client = Mock(side_effect=exc)
                self.assertRaises(
                    type(exc), heartbeat, client, {}, time.monotonic() + 60
                )
                self.assertEqual(client.call_count, 1)

    def test_analyze_requires_complete_decisions(self):
        task = self.store.submit(["a"], "analyze", "local", 1800)[0]
        self.a.take()
        summary = dict(
            task_id=task["task_id"],
            attempt_id=task["attempt_id"],
            status="passed",
            counts={},
            sha256="b" * 64,
        )
        with self.assertRaises(ValueError):
            self.a.update(task, "result", result=summary)
        proof = dict(
            operation="analyze",
            events=2,
            manifest_sha256="a" * 64,
            rule_sha256="d" * 64,
        )
        valid = dict(
            summary, proof=proof, counts=dict(match=0, no_match=2, insufficient_data=0)
        )
        for change in (
            dict(counts={}),
            dict(counts={"issues": 0}),
            dict(proof=dict(proof, operation="verify")),
            dict(proof=dict(proof, events=3)),
            dict(sha256="0" * 64),
            dict(counts=dict(match=0, no_match=1, insufficient_data=1)),
        ):
            with self.assertRaises(ValueError):
                self.a.update(task, "result", result=dict(valid, **change))
        self.assertEqual(
            self.a.update(task, "result", result=valid)["state"], "recorded"
        )

    def setUp(self):
        from handlers.access import Access
        from handlers.runtime_paths import data_root

        identity = patch("handlers.access.current", side_effect=lambda: Access(
            "controller", "test", "administrator", False, home=data_root()
        ))
        identity.start()
        self.addCleanup(identity.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, TOTENKAHN_HOME=str(self.root / "home"))
        env.start()
        self.addCleanup(env.stop)
        self.store = Fleet(self.root / "controller")
        self.clients = []
        for node in ("a", "b"):
            path = self.root / node
            key = secrets.token_bytes(32)
            path.write_bytes(key)
            path.chmod(0o600)
            self.store.register(node, node * 64, path)
            self.clients.append(Local(self.store, node, key, node * 64))
        self.a, self.b = self.clients

    def submit(self):
        return self.store.submit(["a"], "verify", "local", 1800)[0]

    def test_ttl_cli_and_expiry(self):
        for value, expected in [("30m", 1800), ("1h", 3600)]:
            args = parser().parse_args(
                [
                    "submit",
                    "verify",
                    "--profile",
                    "local",
                    "--node",
                    "a",
                    "--ttl",
                    value,
                ]
            )
            self.assertEqual(args.ttl, expected)
        self.submit()
        from datetime import datetime, timezone, timedelta

        with patch("handlers.fleet.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.now(timezone.utc) + timedelta(hours=1)
            self.assertEqual(self.a.take()["state"], "idle")
        self.assertEqual(self.store.view("status")[0]["state"], "expired")

    def test_only_queued_tasks_expire(self):
        task = self.submit()
        self.a.take()
        from datetime import datetime, timezone, timedelta

        with patch("handlers.fleet.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.now(timezone.utc) + timedelta(days=3)
            self.assertEqual(self.a.update(task)["state"], "accepted")

    def test_cross_node_and_replay(self):
        self.submit()
        request = self.a.request({"action": "poll", "inventory": inventory("a")})
        with self.assertRaises(PermissionError):
            self.store.exchange(request, self.b.pin)
        self.store.exchange(request, self.a.pin)
        import sqlite3

        with self.assertRaises(sqlite3.IntegrityError):
            self.store.exchange(request, self.a.pin)
        self.assertEqual(self.b.take()["state"], "idle")

    def test_cancel_and_loss(self):
        cancelled = self.submit()
        self.store.cancel(cancelled["task_id"])
        self.assertEqual(self.a.take()["state"], "idle")
        task = self.submit()
        self.a.take()
        self.store.cancel(task["task_id"])
        self.assertEqual(self.a.update(task)["state"], "cancelling")
        with self.store.transaction() as db:
            db.execute(
                "UPDATE tasks SET updated=? WHERE id=?",
                (time.time() - LEASE - 1, task["task_id"]),
            )
        self.assertEqual(self.store.view("status")[0]["state"], "unknown")
        self.assertEqual(self.a.take()["state"], "idle")

    def test_idempotent_result_and_repeat(self):
        task = self.submit()
        self.a.take()
        summary = dict(
            task_id=task["task_id"],
            attempt_id=task["attempt_id"],
            status="passed",
            counts={"issues": 0},
            sha256="b" * 64,
            **({"proof": dict(operation="verify", events=1, manifest_sha256="a" * 64)}),
        )
        with self.assertRaises(PermissionError):
            self.b.update(task, "result", result=summary)
        for _ in range(2):
            self.assertEqual(
                self.a.update(task, "result", result=summary)["state"], "recorded"
            )
        with self.assertRaises(ValueError):
            self.a.update(task, "result", result=dict(summary, status="failed"))
        self.assertNotEqual(self.submit()["task_id"], task["task_id"])

    def test_active_process_cancelled_on_heartbeat(self):
        import subprocess
        from handlers.fleet_worker import execute

        task = self.submit()
        self.a.take()
        with (
            patch("handlers.fleet_worker.subprocess.Popen") as popen,
            patch("handlers.fleet_worker.finish_worker") as finish,
        ):
            proc = popen.return_value
            proc.poll.return_value = None

            def wait(timeout=None):
                if timeout:
                    self.store.cancel(task["task_id"])
                    raise subprocess.TimeoutExpired("worker", timeout)

            proc.wait.side_effect = wait
            self.assertEqual(
                execute(ROOT, "a", task, self.root, self.a, 30), "cancelled"
            )
            finish.assert_called_once_with(proc, self.root / "worker.log")

    def test_lost_offer_never_reissues_task(self):
        task = self.submit()
        self.assertEqual(self.a.take()["task"], task)
        self.assertEqual(self.a.take()["state"], "busy")
        with self.store.transaction() as db:
            db.execute("UPDATE tasks SET updated=0")
        self.assertEqual(self.a.take()["state"], "idle")
        self.assertEqual(self.store.view("status")[0]["state"], "unknown")

    def test_unverified_ack_not_repeated(self):
        task = self.submit()
        result = poll(ROOT, self.a, 30)
        with self.store.transaction() as db:
            db.execute("DELETE FROM receipts")
        self.assertRaises(PermissionError, self.a.update, task, "result", result=result)

    def test_executor_crash_before_commit(self):
        task = self.submit()
        folder = task_path("a", task["task_id"])
        with patch("handlers.fleet_worker.commit_result", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, poll, ROOT, self.a, 30)
        self.assertFalse((folder / "result.json").exists())
        self.a.store = Fleet(self.store.root)
        with patch("handlers.fleet_worker.execute") as execute:
            reply = poll(ROOT, self.a, 30)
            self.assertEqual(reply["state"], "interrupted")
            self.assertEqual(reply["task_id"], task["task_id"])
            self.assertTrue((folder / "ack").exists())
            self.assertEqual(poll(ROOT, self.a, 30)["state"], "idle")
            execute.assert_not_called()
        self.assertEqual(self.store.view("status")[0]["state"], "error")

    def test_interrupted_task_must_be_authenticated(self):
        task = self.submit()
        with patch("handlers.fleet_worker.commit_result", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, poll, ROOT, self.a, 30)
        folder = task_path("a", task["task_id"])
        (folder / "accepted.json").write_text('{"signature":"bad"}')
        self.assertRaises(PermissionError, poll, ROOT, self.a, 30)
        self.assertFalse((folder / "ack").exists())
        self.assertEqual(self.store.view("status")[0]["state"], "accepted")

    def test_late_interrupted_result_remains_unknown(self):
        self.submit()
        with patch("handlers.fleet_worker.commit_result", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, poll, ROOT, self.a, 30)
        with self.store.transaction() as db:
            db.execute("UPDATE tasks SET updated=0")
        self.store.reconcile()
        self.assertEqual(poll(ROOT, self.a, 30)["status"], "error")
        self.assertEqual(self.store.view("status")[0]["state"], "unknown")
        self.assertEqual(self.store.view("audit")[0]["action"], "late_result_error")

    def test_periodic_maintenance_retries_only_busy_storage(self):
        import sqlite3
        from unittest.mock import Mock
        from handlers.fleet_transport import Controller

        busy = sqlite3.OperationalError("locked")
        setattr(busy, "sqlite_errorcode", sqlite3.SQLITE_BUSY)
        server = Mock(next_check=100)
        server.store.reconcile.side_effect = [busy, None, sqlite3.OperationalError("disk")]
        with patch("handlers.fleet_transport.time.monotonic", return_value=100) as clock:
            Controller.service_actions(server)
            Controller.service_actions(server)
            self.assertEqual(server.store.reconcile.call_count, 1)
            clock.return_value = 106
            Controller.service_actions(server)
            clock.return_value = 112
            self.assertRaises(sqlite3.OperationalError, Controller.service_actions, server)

    def test_controller_denial_is_not_a_local_file_error(self):
        from handlers.fleet_transport import ExchangeDenied, transient
        from handlers.cli_result import error_payload

        exc = ExchangeDenied("Controller denied poll for executor a")
        self.assertFalse(transient(exc))
        self.assertEqual(error_payload(exc)["category"], "controller_denied")
        self.assertEqual(error_payload(PermissionError())["category"], "access_denied")

    def test_result_ack_lost(self):
        task = self.submit()
        folder = task_path("a", task["task_id"])
        original = Local.__call__

        def lose_reply(client, body):
            reply = original(client, body)
            if body["action"] == "result":
                raise ConnectionError("lost reply")
            return reply

        with patch.object(Local, "__call__", lose_reply), self.assertRaises(
            ConnectionError
        ):
            poll(ROOT, self.a, 30)
        self.assertFalse((folder / "ack").exists())
        self.a.store = Fleet(self.store.root)
        self.a.store.reconcile()
        self.assertEqual(poll(ROOT, self.a, 30)["state"], "idle")
        self.assertTrue((folder / "ack").exists())
        self.assertEqual(len(self.store.view("status")), 1)

    def test_blocked_unknown_profile(self):
        task = self.submit()
        result = poll(ROOT, self.a, 30)
        self.assertEqual(result["status"], "blocked")
        self.assertTrue((task_path("a", task["task_id"]) / "ack").exists())
        self.assertEqual(self.store.view("status")[0]["state"], "blocked")

    def test_real_analysis_and_receipt_integrity(self):
        fixtures = self.root / "fixtures"
        fixture_files(fixtures)
        source = fixtures / "events.jsonl"
        source.write_bytes(source.read_bytes().splitlines()[0] + b"\n")
        dataset = self.root / "data"
        import_dump(ROOT, source, dataset, profile="generic-v1")
        approve(
            "a", "local", dataset, fixtures / "baseline.yaml", fixtures / "mapping.json"
        )
        self.store.submit(["a"], "analyze", "local", 1800)
        result = poll(ROOT, self.a, 30)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(
            result["counts"], dict(match=1, no_match=0, insufficient_data=0)
        )
        self.assertEqual(self.store.view("status")[0]["state"], "passed")
        with self.store.transaction() as db:
            db.execute("UPDATE receipts SET mac='changed'")
        self.assertEqual(self.store.view("status")[0]["state"], "needs_verification")

    def test_local_spool_changed_after_lost_reply(self):
        task = self.submit()
        folder = task_path("a", task["task_id"])
        with patch("handlers.fleet_worker.send_result", side_effect=ConnectionError):
            self.assertRaises(ConnectionError, poll, ROOT, self.a, 30)
        (folder / "termination.json").write_text(
            '{"status":"blocked","counts":{},"reason":"changed"}'
        )
        self.assertRaises(PermissionError, poll, ROOT, self.a, 30)
        self.assertFalse((folder / "ack").exists())

    def test_pinned_input_change(self):
        fixtures = self.root / "fixtures"
        fixture_files(fixtures)
        dataset = self.root / "data"
        import_dump(ROOT, fixtures / "events.jsonl", dataset, profile="generic-v1")
        approve("a", "local", dataset)
        self.submit()
        (dataset / "manifest.json").write_text("{}")
        self.assertEqual(poll(ROOT, self.a, 30)["status"], "blocked")

    def test_multi_target_atomic_enqueue(self):
        with self.assertRaises(PermissionError):
            self.store.submit(["a", "unregistered"], "verify", "local", 30)
        self.assertFalse(self.store.view("status"))
        for op, profile in [("other", "local"), ("analyze", "../escape")]:
            with self.assertRaises(ValueError):
                self.store.submit(["a"], op, profile, 60)
        self.assertEqual(self.a.take()["state"], "idle")

    def test_bad_mac_and_revocation(self):
        task = self.submit()
        key = self.a.key
        self.a.key = secrets.token_bytes(32)
        with self.assertRaises(PermissionError):
            self.a.take()
        self.a.key = key
        self.store.revoke("a")
        with self.assertRaises(PermissionError):
            self.a.take()
        self.assertEqual(
            self.store.view("status", task["run_id"])[0]["state"], "cancelled"
        )

    def test_session_pause_resume_stop(self):
        session = Observation(self.root, str(uuid4()))
        session.initialize(259200)
        (session.folder / "rule.yaml").write_text("fixture")
        session.seal()
        with self.assertRaises(ValueError):
            session.request("pause")
        calls = []

        def entry(observation):
            stop = self.root / f"stop-{len(calls)}"
            cancel = Event()
            action = "stop" if calls else "pause"

            def signal(_):
                session.request(action)

            with patch.object(cancel, "wait", side_effect=signal):
                reason = observation.wait(stop, cancel)
            self.assertTrue(stop.exists())
            calls.append(reason)
            with patch("handlers.manual_sessions.segment_record", return_value={}):
                observation.segment(self.root, stop, reason)
            return reason

        def resume(_):
            self.assertEqual(session.status()["phase"], "paused")
            session.request("resume")

        with patch("handlers.manual_sessions.time.sleep", side_effect=resume):
            session.run(entry)
        self.assertEqual(calls, ["paused", "stop"])
        self.assertEqual(session.status()["phase"], "completed")
        self.assertEqual(
            sum(r["action"] == "segment" for r in session.status()["history"]), 2
        )
        with self.assertRaises(ValueError):
            session.request("resume")

    def test_stop_while_paused(self):
        session = Observation(self.root, str(uuid4()))
        session.initialize(None)
        (session.folder / "rule.yaml").write_text("fixture")
        session.seal()

        def entry(observation):
            observation.update("running")
            observation.request("pause")
            return "paused"

        with patch(
            "handlers.manual_sessions.time.sleep",
            side_effect=lambda _: session.request("stop"),
        ):
            session.run(entry)
        self.assertEqual(session.status()["phase"], "completed")

    def test_duration_reached(self):
        session = Observation(self.root, str(uuid4()))
        session.initialize(30)
        with patch(
            "handlers.manual_sessions.time.monotonic", side_effect=[0, 0, 0, 30, 30]
        ):
            self.assertEqual(session.wait(self.root / "stop", Event()), "duration")
        self.assertEqual(session.status()["remaining_seconds"], 0)


if __name__ == "__main__":
    unittest.main()
