import os
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from check_fleet import Local
from handlers.host_guard import require_member_or_standalone
from handlers.manual_sessions import Observation
from handlers.fleet import Fleet, token, validate_summary
from handlers.fleet_worker import inventory
from handlers.evidence import verify_dataset
from reporting.html_report import report_policy


class SecurityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, TOTENKAHN_HOME=str(self.root / "home"))
        env.start()
        self.addCleanup(env.stop)

    def test_parser_limits(self):
        import io
        from handlers.file_handlers import load_sigma_rule, RuleValidationError
        from handlers.dump_readers import bounded_xml_records

        path = self.root / "rule.yaml"
        for value in ["a: &a [*a]", "a: " + "[" * 65 + "0" + "]" * 65, "#" * 2097153]:
            path.write_text(value)
            self.assertRaises(RuleValidationError, load_sigma_rule, path)
        with self.assertRaisesRegex(ValueError, "nesting"):
            list(bounded_xml_records(io.BytesIO(b"<a>" * 129 + b"</a>" * 129)))

    def test_response_integrity(self):
        from handlers.atomic_lifecycle import read_response

        path = self.root / "response.json"
        for value in [
            '{"status":"failed","status":"passed"}',
            '{"n":NaN}',
            " " * 1048577,
        ]:
            path.write_text(value)
            self.assertRaises(ValueError, read_response, path)

    def test_native_byte_budget(self):
        from handlers.columns import Columns

        reader = Columns("python")
        with patch.object(reader, "kernel", True):
            self.assertIsNone(reader.scan(["é" * 4194305], ["key"]))
        self.assertEqual(reader.python_rows, 1)

    def test_ci_rejects_sensitive_files(self):
        from package_ci_release import copy_reports

        source = self.root / "reports"
        source.mkdir()
        (source / "private.KEY").write_text("fixture")
        self.assertRaises(ValueError, copy_reports, source, self.root / "output")

    def test_restore_guard(self):
        from handlers.telemetry import restore

        with patch(
            "handlers.host_guard.require_member_or_standalone",
            side_effect=PermissionError,
        ):
            self.assertRaises(
                PermissionError, restore, self.root, approved=True, root=self.root
            )

    def test_pairing_key_permissions(self):
        from handlers.fleet import secret

        path = self.root / "pair"
        path.write_bytes(os.urandom(32))
        if os.name == "posix":
            path.chmod(0o640)
            self.assertRaises(PermissionError, secret, path)
        path.chmod(0o600)
        self.assertEqual(secret(path), path.read_bytes())

    def test_tls_key_requires_private_regular_file(self):
        from handlers.fleet_transport import context

        key = self.root / "key"
        key.write_bytes(b"fixture")
        if os.name == "posix":
            key.chmod(0o640)
            with self.assertRaises(PermissionError):
                context(False, key, key, key)
        key.chmod(0o600)
        os.link(key, self.root / "other")
        with self.assertRaises(PermissionError):
            context(True, key, key, key)

    def test_session_rechecks_database_and_sidecars(self):
        session = Observation(self.root, str(uuid4()))
        session.initialize(30)
        with session.transaction() as db:
            self.assertEqual(db.execute("PRAGMA trusted_schema").fetchone()[0], 0)
        alias = self.root / "alias"
        os.link(session.db, alias)
        with self.assertRaises(PermissionError):
            session.status()
        alias.unlink()
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(str(session.db) + suffix)
            sidecar.mkdir()
            with self.assertRaises(PermissionError):
                session.status()
            sidecar.rmdir()
        self.assertEqual(session.status()["phase"], "starting")

    def test_private_evidence_and_archive(self):
        from handlers.case_store import create_case, export_case
        from handlers.evidence import import_dump, read_index

        case = self.root / "case"
        create_case(case, "Private case")
        archive = self.root / "export.zip"
        export_case(case, archive)
        source = self.root / "input.jsonl"
        source.write_text('{"host":"test","event_id":"1"}')
        data = self.root / "dataset"
        import_dump(ROOT, source, data, profile="generic-v1")
        if os.name == "posix":
            for path in (case, archive, data):
                self.assertEqual(path.stat().st_mode & 0o077, 0)
        os.link(data / "index.sqlite", self.root / "alias.sqlite")
        with self.assertRaises(ValueError):
            read_index(data)
        self.assertEqual(verify_dataset(data)["status"], "failed")

    def test_commands_equivalent(self):
        for args in (["list", "--json"], ["status", "invalid", "--json"]):
            results = [
                subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(ROOT / "main.py"),
                        *prefix,
                        "campaign",
                        *args,
                    ],
                    capture_output=True,
                    timeout=30,
                )
                for prefix in ([], ["fleet"])
            ]
            self.assertEqual(results[0].returncode, results[1].returncode)
            self.assertEqual(results[0].stdout, results[1].stdout)
            self.assertEqual(results[0].returncode, 2)
            self.assertIn(b"standalone", results[0].stdout + results[0].stderr)

    def test_modified_queue_not_accepted(self):
        store = Fleet(self.root / "controller")
        key = self.root / "pair"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        store.register("alpha", "a" * 64, key)
        client = Local(store, "alpha", key.read_bytes(), "a" * 64)
        store.submit(["alpha"], "verify", "local", 1800)
        with store.transaction() as db:
            db.execute("UPDATE tasks SET mac='wrong'")
        with self.assertRaises(PermissionError):
            client.take()
        self.assertEqual(store.view("status")[0]["state"], "queued")

    def test_domain_role_guard(self):
        with patch("handlers.host_guard.os.name", "nt"):
            for value in (4, 5, 99):
                with patch(
                    "handlers.host_guard.machine_role", return_value=value
                ), self.assertRaises(PermissionError):
                    require_member_or_standalone("test")
            with patch("handlers.host_guard.machine_role", return_value=3):
                require_member_or_standalone("test")

    def test_session_snapshot(self):
        session = Observation(self.root, str(uuid4()))
        session.initialize(30)
        rule = session.folder / "rule.yaml"
        rule.write_text("original")
        session.seal()
        session.update("error")
        rule.write_text("changed")
        with self.assertRaises(PermissionError):
            session.recover()
        rule.write_text("original")
        (session.folder / "context.json").write_text("{}")
        with self.assertRaises(PermissionError):
            session.recover()
        self.assertEqual(session.status()["phase"], "error")

    def test_legacy_observation_does_not_resume_unverified(self):
        session = Observation(self.root, str(uuid4()))
        session.initialize(30)
        session.update("error")
        with self.assertRaises(PermissionError):
            session.recover()

    def test_deny_reserved_windows_names(self):
        for name in ("con", "nul", "aux", "com1", "lpt8", "prn"):
            with self.assertRaises(ValueError):
                token(name)

    def test_cancellation_race_preserves_uncertainty(self):
        store = Fleet(self.root / "controller")
        key = self.root / "pair"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        store.register("alpha", "a" * 64, key)
        client = Local(store, "alpha", key.read_bytes(), "a" * 64)
        store.submit(["alpha"], "verify", "local", 1800)
        with self.assertRaises(PermissionError):
            store.exchange(
                client.request({"action": "poll", "inventory": inventory("alpha")}),
                None,
            )
        task = client.take()["task"]
        store.cancel(task["task_id"])
        result = dict(
            task_id=task["task_id"],
            attempt_id=task["attempt_id"],
            status="passed",
            counts={"issues": 0},
            sha256="b" * 64,
            **({"proof": dict(operation="verify", events=1, manifest_sha256="a" * 64)}),
        )
        client.update(task, "result", result=result)
        row = store.view("status")[0]
        self.assertEqual(row["state"], "unknown")
        self.assertEqual(row["result"], result)

    def test_contradictory_summary(self):
        for counts in ({"issues": 1}, {"insufficient_data": 1}):
            with self.assertRaises(ValueError):
                validate_summary(
                    dict(
                        task_id=str(uuid4()),
                        attempt_id=str(uuid4()),
                        status="passed",
                        counts=counts,
                        sha256="0" * 64,
                    )
                )

    def test_manifest_paths(self):
        for stored in ("other", "originals/../other"):
            (self.root / "manifest.json").write_text(
                json.dumps(
                    {
                        "status": "passed",
                        "files": [dict(name="example", stored=stored, sha256="0" * 64)],
                    }
                )
            )
            self.assertEqual(
                verify_dataset(self.root)["issues"][0]["reason"], "Unsafe stored path"
            )

    def test_html_policy(self):
        self.assertIn("script-src 'none'", report_policy())
        policy = report_policy(search=True)
        self.assertIn("script-src 'sha256-", policy)
        self.assertIn("base-uri 'none'", policy)
        self.assertIn("form-action 'none'", policy)


if __name__ == "__main__":
    unittest.main()
