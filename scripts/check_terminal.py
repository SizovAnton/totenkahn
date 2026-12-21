import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
from rich.console import Console

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from displaying.results import emit_result, render_result, value_text
from displaying.console import show_startup_banner
from handlers.cli_result import run_cli
from handlers.version import VERSION


class Terminal(io.StringIO):

    def isatty(self):
        return True


class TerminalTests(unittest.TestCase):
    def test_command_dispatch_stops_even_on_zero(self):
        import main

        for code in (0, 2, 3, 130):
            with self.subTest(code=code), patch.object(
                main, "dispatch_hunt", return_value=code
            ) as handler, patch.object(main, "dispatch_alert") as later:
                with self.assertRaises(SystemExit) as exit_info:
                    main._dispatch_commands(ROOT, ["hunt", "list"])
                self.assertEqual(exit_info.exception.code, code)
                handler.assert_called_once_with(["hunt", "list"])
                later.assert_not_called()

    def test_import_and_recovery_keep_distinct_result_fields(self):
        from handlers.dump_cli import _dataset_result

        report = dict(
            status="partial", counts={"accepted": 1}, dataset_id="sample",
            quality={}, recovery={}, limitations=[], coverage="incomplete",
            persistence_error="write failed", private_field="excluded",
        )
        common = {"status", "counts", "coverage", "persistence_error", "dataset", "report"}
        imported = _dataset_result(report, ROOT, recovered=False)
        recovered = _dataset_result(report, ROOT, recovered=True)
        self.assertEqual(set(imported), common | {"dataset_id", "quality", "manifest"})
        self.assertEqual(set(recovered), common | {"recovery", "limitations"})
        for key in common:
            self.assertEqual(imported[key], recovered[key])

    def test_dump_engine_defaults_are_shared(self):
        from handlers.dump_cli import _build_parser

        parser = _build_parser()
        for argv in (["import", "a.csv"], ["select", "a"], ["analyze", "a", "--rule", "a.yaml"]):
            with self.subTest(argv=argv):
                args = parser.parse_args(argv)
                self.assertEqual(args.engine, "auto")
                self.assertEqual(args.resource_profile, "production")
                self.assertEqual(args.strategy, "auto")


    def test_node_labels_are_stable_across_processes(self):
        from displaying.fleet_view import node_label
        expected = node_label("alpha")
        self.assertNotEqual(expected.style, node_label("beta").style)
        style = subprocess.check_output(
            [sys.executable, "-B", "-c",
             "from displaying.fleet_view import node_label; print(node_label('alpha').style)"],
            cwd=ROOT, text=True, timeout=15,
        )
        self.assertEqual(style.strip(), expected.style)
        self.assertEqual(expected.plain, "alpha")

    def test_fleet_task_results_and_executor_header(self):
        stream = io.StringIO()
        console = Console(file=stream, width=128, force_terminal=False)
        task = dict(node="beta", state="passed", operation="analyze", profile="local",
                    task_id="id", result=dict(counts=dict(match=3, no_match=1)))
        render_result({"status": [task]}, "Fleet / status", console)
        render_result({"state":"idle"}, "Executor / alpha", console)
        text = stream.getvalue()
        self.assertIn("CONTROLLER", text)
        self.assertIn("beta", text)
        self.assertIn("MATCH 3 / NO MATCH 1", text)
        self.assertIn("EXECUTOR  alpha", text)

    def test_campaign_progress_and_dependencies(self):
        payload = dict(
            campaign_id="test", phase="running", gate_status="needs_verification",
            plan={"join": {"operation":"verify","after":["left","right"]}},
            steps={
                "left":dict(node="alpha", decision="accepted"),
                "right":dict(node="beta", decision="passed", observed="no_match"),
                "join":dict(node="alpha", decision="waiting"),
            },
        )
        for width in (72, 120):
            stream = io.StringIO()
            console = Console(file=stream, width=width, force_terminal=False)
            render_result(payload, "Evidence campaign", console)
            text = " ".join(stream.getvalue().split())
            for expected in ("1/3 resolved", "1 passed", "NO MATCH", "Waiting for left",
                             "alpha", "beta", "left, right", "NEEDS VERIFICATION"):
                self.assertIn(expected, text)
            self.assertNotIn("\x1b", text)
        stream = Terminal()
        emit_result(payload, "Evidence campaign", stream=stream, json_output=True)
        self.assertEqual(json.loads(stream.getvalue()), payload)

    def test_plain_monitor_changes_only(self):
        from displaying.fleet_view import monitor

        stream = Terminal()
        row = dict(node="beta", online=False, health="offline", certificate=dict(validity="valid"),
                   seconds_since_contact=93, inventory=None)
        with patch("sys.stdout", stream), patch.dict(os.environ, NO_COLOR="1"):
            with monitor("Fleet / inventory", False) as refresh:
                refresh(dict(inventory=[row]))
                refresh(dict(inventory=[dict(row, seconds_since_contact=96)]))
                refresh(dict(inventory=[dict(row, health="revoked")]))
        text = stream.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertEqual(text.count("OFFLINE"), 1)
        self.assertEqual(text.count("REVOKED"), 1)
        self.assertEqual(text.count("beta"), 2)

    def test_watch_legacy_windows_and_cursor_cleanup(self):
        from displaying.fleet_view import monitor
        for vt in (0, 4):
            stream = Terminal()
            with patch("sys.stdout", stream), patch.dict(os.environ, {"TERM":"xterm"}, clear=True), patch(
                "displaying.console.sys.platform", "win32"
            ), patch("displaying.console.windows_console_mode", return_value=vt):
                with self.assertRaises(KeyboardInterrupt), monitor("Fleet / status", False) as refresh:
                    refresh(dict(status=[]))
                    raise KeyboardInterrupt
            self.assertIn("CONTROLLER", stream.getvalue())
            if vt:
                self.assertIn("\x1b[?25h", stream.getvalue())
            else:
                self.assertNotIn("\x1b", stream.getvalue())

    def test_redirected_result_preserves_json(self):
        stream = io.StringIO()
        value = {"status": "passed", "name": "тест", "count": 3}
        emit_result(value, stream=stream)
        self.assertEqual(json.loads(stream.getvalue()), value)
        self.assertNotIn("\x1b", stream.getvalue())

    def test_explicit_json_even_in_terminal(self):
        stream = Terminal()
        value = {"status": "error", "reason": "fixture"}
        emit_result(
            value, json_output=True, stream=stream, human_payload={"different": True}
        )
        self.assertEqual(json.loads(stream.getvalue()), value)

    def test_interactive_result_is_readable_not_json(self):
        stream = Terminal()

        with patch.dict(
            os.environ, {"NO_COLOR": "1", "TERM": "xterm-256color", "FORCE_COLOR": "1"}
        ):
            emit_result(
                {
                    "status": "passed",
                    "counts": {"match": 1, "no_match": 2},
                    "report": "C:\\Test Env\\report.json",
                },
                "Hunting",
                stream=stream,
            )

        text = stream.getvalue()
        self.assertIn("Hunting", text)
        self.assertIn("PASS", text)
        self.assertIn("Counts", text)
        self.assertNotIn('"status":', text)
        self.assertNotIn("\x1b", text)
        self.assertIn("C:\\Test Env\\report.json", text)

    def test_status_styles_distinguish_decision_from_failure(self):
        self.assertEqual(value_text("match", "decision").style, "bold green")
        self.assertEqual(value_text("no_match", "decision").style, "bold yellow")
        self.assertEqual(value_text("error", "status").style, "bold red")
        self.assertEqual(value_text("met", "status").style, "bold green")
        self.assertEqual(value_text("insufficient_data", "status").style, "bold yellow")
        self.assertEqual(value_text("NO MATCH", "Status").style, "bold yellow")

    def test_untrusted_markup_and_control_sequences_are_not_executed(self):
        stream = io.StringIO()
        console = Console(file=stream, force_terminal=False, width=100, markup=False)
        render_result(
            {"status": "passed", "raw": "[red]literal[/red]\x1b[31m\u202e"},
            "Evidence",
            console,
        )
        text = stream.getvalue()
        self.assertIn("[red]literal[/red]", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u202e", text)
        self.assertIn("\\u001b", text)

    def test_nested_checks_and_links_have_labels(self):
        stream = io.StringIO()
        console = Console(file=stream, force_terminal=False, width=100)
        render_result(
            {
                "status": "needs_verification",
                "compatibility": {"fields": {"CommandLine": {"present": False}}},
                "source": {"sha256": "abc"},
                "locator": {"line": 3},
                "mappings": {"host": ["host"]},
            },
            "Evidence",
            console,
        )
        text = stream.getvalue()
        self.assertIn("Evidence compatibility", text)
        self.assertIn("Original record location", text)
        self.assertIn("Mapping paths (not event values)", text)
        self.assertIn("UNKNOWN is not NO MATCH", text)

    def test_summary_limits_are_explicit(self):
        stream = io.StringIO()
        console = Console(file=stream, force_terminal=False, width=120)
        render_result(
            {"status": "passed", "items": [{"value": "x" * 1500}] * 20},
            "Records",
            console,
        )
        text = stream.getvalue()
        self.assertIn("8 more entries", text)
        self.assertIn("more characters", text)
        self.assertIn("--json", text)

    def test_narrow_terminal_does_not_raise(self):
        stream = io.StringIO()
        render_result(
            {
                "status": "failed",
                "jobs": [{"id": "a-long-job", "violations": ["not_met=1 exceeds 0"]}],
            },
            "CI",
            Console(file=stream, width=32),
        )
        self.assertTrue(stream.getvalue())

    def test_cp1252_stream_is_safe(self):
        data = io.BytesIO()
        stream = io.TextIOWrapper(data, encoding="cp1252", errors="backslashreplace")
        render_result(
            {"status": "passed", "name": "Подія → правило"},
            "Evidence",
            Console(file=stream, legacy_windows=False, force_terminal=False, width=80),
        )
        stream.flush()
        self.assertTrue(data.getvalue())
        stream.detach()

    def test_exception_remains_json_for_automation(self):
        output = io.StringIO()

        def fail():
            raise ValueError("fixture error")

        with patch("sys.stdout", output):
            code = run_cli(fail)

        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())["status"], "error")

    def test_exception_readable_in_terminal(self):
        output = Terminal()

        def fail():
            raise ValueError("fixture error")

        with (
            patch("sys.stdout", output),
            patch("sys.argv", ["totenkahn"]),
            patch.dict(os.environ, {"NO_COLOR": "1"}),
        ):
            code = run_cli(fail)

        self.assertEqual(code, 2)
        self.assertIn("ERROR", output.getvalue())
        self.assertIn("fixture error", output.getvalue())

    def test_banner_suppressed_with_redirected_stdout(self):
        error = Terminal()

        with patch("sys.stdout", io.StringIO()):
            show_startup_banner([], error)

        self.assertEqual(error.getvalue(), "")

    def test_cli_json_is_still_parseable(self):
        for command in (["dump", "profiles", "--json"], ["dump", "profiles"]):
            process = subprocess.run(
                [sys.executable, "-B", str(ROOT / "main.py"), *command],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertEqual(json.loads(process.stdout)["status"], "passed")
            self.assertNotIn("T  O  T  E  N  K  A  H  N", process.stderr)

    def test_builder_bootstraps_without_site_packages(self):
        process = subprocess.run(
            [
                sys.executable,
                "-S",
                "-B",
                str(ROOT / "scripts/build_windows_acceptance.py"),
                "--help",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn("--source-commit", process.stdout)

    def test_bootstrap_error_and_interrupt_without_rich(self):
        code = "from handlers.cli_result import run_cli; print(run_cli(lambda: 0)); print(run_cli(lambda: (_ for _ in ()).throw(ValueError('fixture')))); print(run_cli(lambda: (_ for _ in ()).throw(KeyboardInterrupt())))"
        process = subprocess.run(
            [sys.executable, "-S", "-B", "-c", code],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn('"status": "error"', process.stdout)
        self.assertIn('"status": "interrupted"', process.stdout)
        self.assertTrue(process.stdout.rstrip().endswith("130"))

    def test_no_color_banner_has_no_ansi_even_if_color_forced(self):
        stream = Terminal()

        with (
            patch.dict(
                os.environ,
                {"NO_COLOR": "1", "TERM": "xterm-256color", "FORCE_COLOR": "1"},
            ),
            patch("sys.stdout", stream),
        ):
            show_startup_banner(["dump", "list"], stream)

        self.assertEqual(
            stream.getvalue(),
            f"\n    T  O  T  E  N  K  A  H  N\n             v{VERSION}\n\n",
        )
        self.assertNotIn("\x1b", stream.getvalue())

    def test_no_color_legacy_console_has_no_styles(self):
        from displaying.console import create_console

        stream = Terminal()

        with (
            patch.dict(
                os.environ,
                {"NO_COLOR": "1", "TERM": "xterm-256color", "FORCE_COLOR": "1"},
            ),
            patch("sys.stdout", stream),
        ):
            create_console().print("Example", style="bold red")

        self.assertEqual(stream.getvalue().strip(), "Example")

    def test_windows_without_vt_never_emits_escape_codes(self):
        from displaying.console import console_capabilities, create_console

        for mode in (0, 3):
            with self.subTest(mode=mode):
                stream = Terminal()
                with (
                    patch.dict(
                        os.environ, {"FORCE_COLOR": "1", "TERM": "xterm"}, clear=True
                    ),
                    patch("displaying.console.sys.platform", "win32"),
                    patch("displaying.console.windows_console_mode", return_value=mode),
                ):
                    self.assertEqual(console_capabilities(stream)["rendering"], "plain")
                    create_console(stream).print("PASS", style="bold green")
                    emit_result({"status": "passed"}, stream=stream)

                self.assertNotIn("\x1b", stream.getvalue())
                self.assertIn("PASS", stream.getvalue())

    def test_windows_vt_probe_uses_requested_stream(self):
        from displaying.console import console_capabilities

        stream = Terminal()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("displaying.console.sys.platform", "win32"),
            patch("displaying.console.windows_console_mode", return_value=4) as probe,
        ):
            self.assertEqual(console_capabilities(stream)["rendering"], "ansi")
            probe.assert_called_once_with(stream)

    def test_failed_windows_probe_falls_back_to_plain(self):
        from displaying.console import create_console

        stream = Terminal()
        with (
            patch.dict(os.environ, {"FORCE_COLOR": "1"}, clear=True),
            patch("displaying.console.sys.platform", "win32"),
            patch(
                "displaying.console.windows_console_mode",
                side_effect=OSError("probe unavailable"),
            ),
        ):
            create_console(stream).print("Error", style="bold red")

        self.assertEqual(stream.getvalue().strip(), "Error")

    def test_redirected_output_ignores_forced_color(self):
        stream = io.StringIO()
        with patch.dict(os.environ, {"FORCE_COLOR": "1"}, clear=True):
            emit_result({"status": "passed"}, stream=stream)

        self.assertEqual(json.loads(stream.getvalue()), {"status": "passed"})

    def test_argument_error_json_is_single_document(self):
        process = subprocess.run(
            [sys.executable, "-B", str(ROOT / "main.py"), "dump", "import", "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(process.returncode, 2)
        result = json.loads(process.stdout)
        self.assertEqual(result["category"], "invalid_arguments")
        self.assertIn("source", result["reason"])
        self.assertNotIn("\x1b", process.stdout)

    def test_error_classification_preserves_observed_cause(self):
        from handlers.cli_result import error_payload

        missing = error_payload(FileNotFoundError(2, "Missing", "fixture.json"))
        self.assertEqual(missing["category"], "path_not_found")
        self.assertEqual(missing["filename"], "fixture.json")
        denied = error_payload(PermissionError(13, "Denied", "fixture.json"))
        self.assertEqual(denied["category"], "access_denied")
        self.assertIn("does not establish antivirus", denied["next_action"])
        self.assertEqual(
            error_payload(RuntimeError("unknown"))["category"],
            "operation_failed_cause_not_confirmed",
        )

    def test_dependency_preparation_progress_does_not_pollute_json(self):
        from handlers.dependency_cli import dispatch

        plan = {
            "data_directory": "fixture",
            "discovery": {"candidates": {}},
            "packages": [],
            "actions": [],
            "system_changes": "none",
            "separate": "none",
        }
        for flags in ([], ["--json"]):
            with self.subTest(flags=flags):
                stdout, stderr = io.StringIO(), io.StringIO()
                with (
                    patch("sys.stdout", stdout),
                    patch("sys.stderr", stderr),
                    patch(
                        "handlers.dependency_cli.dependencies.plan", return_value=plan
                    ),
                    patch(
                        "handlers.dependency_cli.dependencies.prepare",
                        return_value={"status": "passed"},
                    ),
                ):
                    result = dispatch(
                        ROOT, ["dependencies", "prepare", "--yes", *flags]
                    )

                self.assertEqual(result, 0)
                self.assertEqual(json.loads(stdout.getvalue()), {"status": "passed"})
                self.assertIn("first-run dependency preparation", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
