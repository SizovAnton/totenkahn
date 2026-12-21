from contextlib import redirect_stderr
from email.message import Message
import io
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError, HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers import telemetry, package_cache
from handlers.alert_acceptance import fixtures
from handlers.alert_validation import evaluate_alerts, run_alert_validation
from handlers.dump_analysis import bridge_event
from handlers.evidence import (
    PROFILES,
    SPLUNK_SOURCES,
    normalize,
    import_dump,
    verify_dataset,
)


class TransportTests(unittest.TestCase):
    def probe(self, action, bodies, *, background=False):
        calls = []

        def run(args, **kwargs):
            path = Path(args[args.index("-ResponsePath") + 1])
            calls.append(path)
            self.flags.append(kwargs["creationflags"])
            body = bodies.pop(0)
            if body is not None:
                path.write_bytes(body)
            return subprocess.CompletedProcess(args, 0, b"noise", b"private")

        self.calls = calls
        self.flags = []
        with patch.object(telemetry.sys, "platform", "win32"), patch.object(
            telemetry, "powershell", return_value="powershell.exe"
        ), patch.object(telemetry.subprocess, "run", run):
            return telemetry.backend(ROOT, {"action": action}, background=background)

    def test_worker_probe_console_and_diagnostics(self):
        success = b'{"status":"passed","result":{"ok":true}}'
        stream = io.StringIO()
        with patch.object(subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), redirect_stderr(stream):
            self.probe("observe", [None, success], background=True)
            self.assertEqual(self.flags, [0x08000000, 0x08000000])
            self.probe("observe", [success])
            self.assertEqual(self.flags, [0])
            self.probe("set", [success], background=True)
            self.assertEqual(self.flags, [0])
        entries = [json.loads(line.split(" ", 1)[1]) for line in stream.getvalue().splitlines()
                   if line.startswith("TK_HELPER ")]
        self.assertEqual([item["attempt"] for item in entries], [1, 2])
        self.assertTrue(all(item["elapsed_ms"] >= 0 for item in entries))
        self.assertNotIn("private", stream.getvalue())

    def test_retry_only_observation(self):
        result = self.probe(
            "observe", [None, b'{"status":"passed","result":{"ok":true}}']
        )
        self.assertTrue(result["ok"])
        self.assertEqual(len(set(self.calls)), 2)
        self.assertFalse(any(path.exists() for path in self.calls))

    def test_mutation_never_retried(self):
        with self.assertRaisesRegex(ValueError, "response_bytes=1") as caught:
            self.probe("set", [b"{"])
        self.assertNotIn("private", str(caught.exception))
        self.assertEqual(len(self.calls), 1)

    def test_no_retry_policy_error(self):
        with self.assertRaisesRegex(ValueError, "blocked"):
            self.probe("observe", [b'{"status":"error","reason":"blocked"}'])
        self.assertEqual(len(self.calls), 1)

    def test_download_errors(self):
        package: dict = dict(
            component_id="x",
            version="1",
            size=1,
            sha256="a" * 64,
            url="https://example.invalid/test?private=yes",
        )
        for cause, message in [
            (URLError(socket.gaierror()), "DNS"),
            (URLError(ssl.SSLError()), "TLS"),
            (HTTPError(package["url"], 403, "", Message(), None), "HTTP 403"),
        ]:
            with tempfile.TemporaryDirectory() as work, patch.object(
                package_cache, "build_opener"
            ) as opener:
                opener.return_value.open.side_effect = cause
                with self.assertRaisesRegex(OSError, message) as caught:
                    package_cache.obtain_package(package, Path(work))
                self.assertNotIn("private", str(caught.exception))


class SourceTests(unittest.TestCase):
    def test_profiles(self):
        config = json.loads(
            (ROOT / "config/default.config").read_text(encoding="utf-8")
        )
        for name, (channel, provider, code) in SPLUNK_SOURCES.items():
            row = dict(
                LogName=channel, SourceName=provider, EventCode=code, RecordNumber="12"
            )
            if code == "4688":
                row.update(
                    Account_Name="actor",
                    Account_Domain="LAB",
                    Security_ID="sid",
                    Process_Command_Line="cmd",
                    New_Process_ID="0xa",
                    Creator_Process_ID="0x1",
                )
            else:
                row.update(
                    User="actor", ParentUser="other", CommandLine="cmd", ProcessId="10"
                )
            profile = PROFILES[name]
            event, mapping, _ = normalize({"result": row}, profile)
            self.assertEqual(event["process_id"], 10)
            self.assertEqual(event["user"], "actor")
            self.assertEqual(mapping["user"]["path"][0], "result")
            self.assertEqual(event["command_line"], "cmd")
            item, _ = bridge_event(
                [1],
                {"format": "csv", "profile": profile},
                {"fields": {}, "logsource": {}},
                config,
                {},
                decoded=(event, mapping),
            )
            self.assertEqual(item["source"]["category"], "process_creation")
            row["SourceName"] = "other"
            conflict, _, _ = normalize(row, profile)
            self.assertNotIn("source_profile", conflict)
            self.assertTrue(conflict["normalization_conflicts"])

    def test_security_display_provider(self):
        profile = PROFILES["splunk-windows-security-v1"]
        display = "Microsoft Windows security auditing."
        canonical = "Microsoft-Windows-Security-Auditing"
        record = dict(SourceName=display, Channel="Security", EventCode="4688",
                      CommandLine="sample", ProviderName=canonical)
        event, trace, _ = normalize(record, profile)
        self.assertEqual(event["source_profile"], profile["id"])
        self.assertEqual(event["provider"], canonical)
        self.assertEqual(event["fields"]["SourceName"], display)
        self.assertEqual(trace["provider"]["original_value"], display)
        self.assertEqual(trace["provider"]["conversion"], "windows_security_provider_display_name")
        self.assertFalse(event.get("normalization_conflicts"))
        legacy = profile.copy()
        del legacy["provider_display_name"]
        previous, _, warnings = normalize(record, legacy)
        self.assertNotIn("source_profile", previous)
        self.assertIn("unconfirmed_splunk_source", warnings)

    def test_security_alias_does_not_override_conflicts(self):
        record = dict(SourceName="Microsoft Windows security auditing.", Channel="Security", EventCode="4688")
        for change in (dict(ProviderName="other"), dict(SourceName="Microsoft Windows security auditing.X"),
                       dict(Channel="System"), dict(EventCode="4689")):
            event, _, warnings = normalize(dict(record, **change), PROFILES["splunk-windows-security-v1"])
            self.assertNotIn("source_profile", event)
            self.assertIn("unconfirmed_splunk_source", warnings)
            self.assertTrue(event["normalization_conflicts"])

    def test_ambiguous_names(self):
        row = dict(Account_Name=["a", "b"], CommandLine="a", Process_Command_Line="b")
        event, trace, _ = normalize(row, PROFILES["splunk-windows-security-v1"])
        self.assertIsNone(event["user"])
        self.assertIsNone(event["command_line"])
        self.assertEqual(trace["command_line"]["state"], "conflict")
        self.assertEqual(event["fields"], row)

    def test_event_type_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "rows.json"
            dest = Path(tmp) / "dataset"
            src.write_text(
                json.dumps(
                    [
                        {
                            "_id": i,
                            "fields": {
                                "event.id": [i],
                                "event.type": ["start"],
                                "host.name": ["lab"],
                                "@timestamp": ["2026-01-01T00:00:00Z"],
                            },
                        }
                        for i in ("a", "b")
                    ]
                )
            )
            report = import_dump(ROOT, src, dest, profile="elastic-discover-v1")
            self.assertEqual(report["quality"]["event_types"], [["start", 2]])
            self.assertEqual(verify_dataset(dest)["status"], "passed")

    def test_start_only(self):
        for kind in (["end"], ["start", "end"], []):
            spec, events, alerts = fixtures()
            events["hits"]["hits"][0]["fields"]["event.type"] = kind
            self.assertEqual(
                evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data"
            )

    def test_conflicting_ancestor_representations(self):
        spec, events, alerts = fixtures()
        alerts["hits"]["hits"][0]["fields"]["kibana.alert.ancestors"] = [
            {"index": "other", "id": "different"}
        ]
        self.assertEqual(evaluate_alerts(spec, events, alerts)["outcome"], "insufficient_data")

    def test_console_format_is_not_json(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            path = folder / "response.json"
            path.write_text('{"value":"""invalid"""}', encoding="utf-8")
            report = run_alert_validation(path, path, path, folder / "review")
            self.assertEqual(report["status"], "error")
            self.assertIn("triple quotes", report["reason"])
