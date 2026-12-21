import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.ci import run_ci, load_config
from handlers.release_manifest import REQUIRED_FILES, build_manifest, write_manifest
from scripts.package_ci_release import package


def candidate_evidence(build, commit):
    from handlers.release_manifest import describe_file
    from handlers.version import VERSION
    from scripts.build_windows_acceptance import snapshot
    from scripts.check_ci_gates import performance, verify_detection, ROWS, MODES

    def write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    release = build / "release"
    inputs = snapshot(ROOT)
    write(build / "source-inputs.json", inputs)
    write(
        release / "build-provenance.json",
        dict(
            reference_commit=commit,
            source_files=inputs,
            inputs_unchanged_during_build=True,
        ),
    )
    regression = dict(status="passed", tests=1, errors=0, failures=0, skipped=[])
    for folder in ("quality", "source-checks"):
        data = dict(status="passed", checks=dict(regression=regression))
        write(build / folder / "report.json", data)
        write(release / (folder + "-report.json"), data)
    (release / "release-manifest.json").unlink()
    write_manifest(
        release, build_manifest(release, version=VERSION, source_commit=commit)
    )
    report = json.loads((build / "build-report.json").read_text())
    report.setdefault(
        "limitations",
        ["Modules unavailable"] if report["status"] == "passed_with_warnings" else [],
    )
    write(
        build / "acceptance/report.json",
        dict(
            status=report["status"],
            limitations=report["limitations"],
            atomic_tests_executed=0,
            checks=dict(
                regression=regression,
                windows_release=dict(core_status="passed", release_unchanged=True),
            ),
        ),
    )
    config = ROOT / "examples/ci/pipeline.json"
    (build / "ci/report.json").unlink()
    (build / "ci").rmdir()
    run_ci(config, build / "ci")
    samples = [
        dict(
            rows=ROWS,
            results={
                mode: dict(
                    native_rows=0 if mode == "python" else ROWS * 2,
                    selected=ROWS // 2,
                    digest="a" * 64,
                    quality_seconds=1,
                    filter_seconds=1,
                )
                for mode in MODES
            },
        )
        for _ in range(3)
    ]
    checks = dict(
        detection=verify_detection(build / "ci", config),
        campaign=dict(
            status="passed",
            observed=dict(alpha="match", beta="no_match"),
            pending="needs_verification",
            negative="failed",
        ),
        performance=performance(samples),
    )
    write(
        build / "gates/report.json",
        dict(schema_version=1, status="passed", checks=checks, samples=samples),
    )
    write(build / "finding-ci/report.json", dict(status="passed"))
    write(
        build / "finding-negative-ci/report.json",
        dict(status="failed", jobs=[dict(counts=dict(regressed=1))]),
    )
    report.update(
        atomic_tests_executed=0,
        ci_gates=describe_file(build / "gates/report.json"),
        release_manifest=describe_file(release / "release-manifest.json"),
    )
    write(build / "build-report.json", report)
    return report["release_manifest"]["sha256"]


class CITests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="totenkahn-ci-test-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / "pipeline.json"
        self.data = {
            "schema_version": 1,
            "gates": {},
            "jobs": [
                {
                    "id": "smoke",
                    "suite": str(ROOT / "examples/ci/suite.json"),
                    "baseline": str(ROOT / "examples/regression/baseline.yaml"),
                    "candidate": str(ROOT / "examples/ci/candidate.yaml"),
                },
            ],
        }

    def run_pipeline(self):
        self.config.write_text(json.dumps(self.data), encoding="utf-8")

        return run_ci(self.config, self.root / "out")

    def test_positive_negative_and_evidence_links(self):
        report = self.run_pipeline()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["jobs"][0]["counts"]["cases"], 2)
        self.assertTrue((self.root / "out" / report["jobs"][0]["html"]).is_file())
        junit = ET.parse(self.root / "out/junit.xml").getroot()
        self.assertEqual(junit.get("failures"), "0")
        self.assertEqual(junit.get("tests"), "3")

    def test_regression_and_insufficient_are_not_success(self):
        self.data["jobs"][0]["suite"] = str(ROOT / "examples/regression/suite.json")
        self.data["jobs"][0]["candidate"] = str(
            ROOT / "examples/regression/candidate.yaml"
        )
        report = self.run_pipeline()
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["jobs"][0]["counts"]["regressed"], 1)
        junit = ET.parse(self.root / "out/junit.xml").getroot()
        self.assertEqual(junit.get("skipped"), "1")
        self.assertGreater(int(junit.get("failures", "0")), 0)

    def test_thresholds_keep_raw_case_failures_visible(self):
        self.data["jobs"][0]["candidate"] = str(
            ROOT / "examples/regression/candidate.yaml"
        )
        self.data["gates"] = {"max_not_met": 1, "max_regressed": 1}
        self.assertEqual(self.run_pipeline()["status"], "passed")
        self.assertEqual(
            ET.parse(self.root / "out/junit.xml").getroot().get("failures"), "1"
        )

    def test_bad_job_does_not_hide_other_jobs(self):
        self.data["jobs"].insert(
            0,
            {**self.data["jobs"][0], "id": "broken", "suite": "missing.json"},
        )
        report = self.run_pipeline()
        self.assertEqual(report["status"], "error")
        self.assertEqual(report["jobs"][1]["status"], "passed")
        self.assertEqual(
            ET.parse(self.root / "out/junit.xml").getroot().get("errors"), "1"
        )

    def test_invalid_config_produces_error_reports(self):
        self.data["gates"] = {"max_not_met": True}
        self.assertEqual(self.run_pipeline()["status"], "error")
        self.assertTrue((self.root / "out/report.html").is_file())

    def test_empty_jobs_and_unknown_gates_rejected(self):
        for data in (
            {**self.data, "jobs": []},
            {**self.data, "gates": {"typo": 0}},
            {**self.data, "gates": {"min_cases": 0}},
        ):
            self.config.write_text(json.dumps(data))

            with self.assertRaises(ValueError):
                load_config(self.config)

    def test_duplicate_json_keys_rejected(self):
        self.config.write_text('{"jobs": [], "jobs": []}')

        with self.assertRaises(ValueError):
            load_config(self.config)

    def test_existing_evidence_never_overwritten(self):
        self.run_pipeline()
        before = (self.root / "out/report.json").read_bytes()

        with self.assertRaises(FileExistsError):
            run_ci(self.config, self.root / "out")

        self.assertEqual(before, (self.root / "out/report.json").read_bytes())

    def test_cli_codes_and_no_dependency_setup(self):
        self.config.write_text(json.dumps(self.data))
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "main.py"),
                "ci",
                "--config",
                str(self.config),
                "--output-dir",
                str(self.root / "cli"),
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "passed")
        self.data["jobs"][0]["candidate"] = str(
            ROOT / "examples/regression/candidate.yaml"
        )
        self.config.write_text(json.dumps(self.data))
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "main.py"),
                "ci",
                "--config",
                str(self.config),
                "--output-dir",
                str(self.root / "failed"),
            ],
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_interrupt_not_success_and_xml_invalid_characters(self):
        self.config.write_text(json.dumps(self.data))

        with patch("handlers.ci.run_regression", side_effect=KeyboardInterrupt):
            report = run_ci(self.config, self.root / "out")

        self.assertEqual(report["status"], "interrupted")
        from handlers.ci import xml_text

        self.assertEqual(xml_text("a\x00b"), "a�b")

    def test_banner_is_compact_and_machine_output_is_silent(self):
        import io
        from displaying.console import show_startup_banner

        class Terminal(io.StringIO):

            def isatty(self):
                return True

        stream = Terminal()

        with patch("sys.stdout", stream):
            show_startup_banner([], stream)

        self.assertIn("T  O  T  E  N  K  A  H  N", stream.getvalue())
        self.assertRegex(stream.getvalue(), r"v\d+\.\d+\.\d+")
        self.assertLessEqual(len(stream.getvalue().splitlines()), 6)

        for arguments in (["ci"], ["doctor", "--json"], ["--atomic-plan"]):
            stream = Terminal()
            show_startup_banner(arguments, stream)
            self.assertEqual(stream.getvalue(), "")

        redirected = io.StringIO()
        show_startup_banner([], redirected)
        self.assertEqual(redirected.getvalue(), "")

    def test_new_default_data_root_and_override(self):
        from handlers.runtime_paths import data_root
        import os

        with patch(
            "handlers.runtime_paths.Path.home",
            side_effect=RuntimeError("No home directory"),
        ) as home:
            with patch.dict(os.environ, {"LOCALAPPDATA": str(self.root)}, clear=True):
                self.assertEqual(data_root(), self.root / "totenkahn")

            with patch.dict(
                os.environ, {"TOTENKAHN_HOME": str(self.root / "custom")}, clear=True
            ):
                self.assertEqual(data_root(), self.root / "custom")

            with patch.dict(
                os.environ,
                {
                    "TOTENKAHN_HOME": str(self.root / "custom"),
                    "LOCALAPPDATA": str(self.root),
                },
                clear=True,
            ):
                self.assertEqual(data_root(), self.root / "custom")

            home.assert_not_called()

        with patch.dict(os.environ, {}, clear=True):
            with patch(
                "handlers.runtime_paths.Path.home", return_value=self.root
            ) as home:
                self.assertEqual(data_root(), self.root / ".local/share/totenkahn")
                home.assert_called_once_with()

    def prepare_build(self, status="passed"):
        build = self.root / "build"
        release = build / "release"
        release.mkdir(parents=True)

        for name in REQUIRED_FILES | {"examples/fixture.json"}:
            path = release / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("inert fixture")

        write_manifest(
            release,
            build_manifest(release, version="fixture", source_commit="1" * 40),
        )
        (build / "acceptance").mkdir()
        (build / "ci").mkdir()
        (build / "acceptance/report.json").write_text(json.dumps({"status": status}))
        (build / "ci/report.json").write_text('{"status":"passed"}')
        (build / "build-report.json").write_text(
            json.dumps(
                {
                    "status": status,
                    "build_status": "passed",
                    "acceptance_status": status,
                }
            ),
        )

        candidate_evidence(build, "1" * 40)
        return build

    def test_reject_incomplete_campaign_without_scheduling(self):
        from handlers.campaign import create
        from handlers.fleet import Fleet
        import os

        with patch.dict(os.environ, TOTENKAHN_HOME=str(self.root)):
            store = Fleet(self.root / "controller")
            key = self.root / "key"
            key.write_bytes(b"a" * 32)
            key.chmod(0o600)
            store.register("alpha", "a" * 64, key)
            cid = create(
                store,
                {
                    "steps": [
                        dict(
                            id="read",
                            node="alpha",
                            operation="analyze",
                            profile="local",
                            expect="match",
                        )
                    ]
                },
            )
            before = store.view("audit")
            out = self.root / "pending"
            report = run_ci(ROOT / "examples/ci/pipeline.json", out, cid)
            self.assertEqual(report["status"], "needs_verification")
            self.assertEqual(store.view("audit"), before)
            self.assertEqual(ET.parse(out / "junit.xml").getroot().get("failures"), "1")
            self.assertIn("queued", (out / "report.html").read_text(encoding="utf-8"))

    def test_campaign_needs_explicit_expectations(self):
        from handlers.ci import campaign_job

        result = dict(
            phase="passed",
            gate_status="passed",
            hosts={},
            plan={"check": {"operation": "analyze", "node": "alpha"}},
            steps={"check": {"decision": "passed"}},
            detection_expectation="not_evaluated",
        )
        with patch("handlers.fleet.Fleet"), patch(
            "handlers.campaign.inspect_campaign", return_value=result
        ):
            self.assertEqual(campaign_job("missing")["status"], "needs_verification")

    def test_candidate_provenance_and_gate_integrity(self):
        build = self.prepare_build()
        dest = self.root / "delivery"
        with self.assertRaisesRegex(ValueError, "commit"):
            package(build, dest, expected_commit="2" * 40)
        for name in (
            "source-inputs.json",
            "gates/report.json",
            "ci/junit.xml",
            "quality/report.json",
            "finding-negative-ci/report.json",
        ):
            file = build / name
            original = file.read_bytes()
            file.write_bytes(b'{"status":"failed"}')
            with self.subTest(name=name), self.assertRaises(ValueError):
                package(build, dest)
            file.write_bytes(original)
            self.assertFalse(dest.exists())

    def test_reject_missing_archive_entry(self):
        from scripts.package_ci_release import verify_archive

        build = self.prepare_build()
        archive = self.root / "incomplete.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.write(build / "release/totenkahn.exe", "totenkahn.exe")
        with self.assertRaisesRegex(ValueError, "missing"):
            verify_archive(archive, build / "release", "a" * 64)

    def test_relative_performance_median_and_parity(self):
        from scripts.check_ci_gates import performance

        build = self.prepare_build()
        samples = json.loads((build / "gates/report.json").read_text())["samples"]
        samples[0]["results"]["native"]["quality_seconds"] = 30
        self.assertEqual(performance(samples)["status"], "passed")
        samples[1]["results"]["native"]["quality_seconds"] = 3
        self.assertRaises(ValueError, performance, samples)
        samples[1]["results"]["native"]["quality_seconds"] = 1
        samples[0]["results"]["auto"]["digest"] = "b" * 64
        self.assertRaises(ValueError, performance, samples)
        self.assertRaises(ValueError, performance, samples[:2])

    def test_reject_unknown_report_schema(self):
        from scripts.check_ci_gates import verify_detection

        build = self.prepare_build()
        path = build / "ci/report.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        for version in (True, 2, "1"):
            report["schema_version"] = version
            path.write_text(json.dumps(report), encoding="utf-8")
            self.assertRaises(
                ValueError,
                verify_detection,
                build / "ci",
                ROOT / "examples/ci/pipeline.json",
            )

    def test_candidate_archive_and_optional_limitations(self):
        build = self.prepare_build("passed_with_warnings")
        archive = package(build, self.root / "delivery")

        with zipfile.ZipFile(archive) as bundle:
            self.assertIn("totenkahn.exe", bundle.namelist())
            self.assertIn("release-manifest.json", bundle.namelist())

        self.assertTrue((archive.parent / "SHA256SUMS").is_file())
        self.assertEqual(
            json.loads((archive.parent / "build-report.json").read_text())["status"],
            "passed_with_warnings",
        )

    def test_candidate_rejects_modified_release(self):
        build = self.prepare_build()
        (build / "release/totenkahn.exe").write_text("changed")

        with self.assertRaises(ValueError):
            package(build, self.root / "delivery")

        self.assertFalse((self.root / "delivery").exists())

    def test_candidate_rejects_failed_core_or_ci(self):
        build = self.prepare_build("error")

        with self.assertRaises(ValueError):
            package(build, self.root / "delivery")

        (build / "build-report.json").write_text(
            '{"status":"passed","build_status":"passed","acceptance_status":"passed"}',
        )
        (build / "acceptance/report.json").write_text('{"status":"passed"}')
        (build / "ci/report.json").write_text('{"status":"failed"}')

        with self.assertRaises(ValueError):
            package(build, self.root / "delivery")


if __name__ == "__main__":
    unittest.main()
