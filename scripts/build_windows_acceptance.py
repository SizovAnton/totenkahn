import argparse
from datetime import datetime
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import time
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.release_manifest import (
    build_manifest,
    write_manifest,
    verify_release,
    describe_file,
    validate_commit,
)

from handlers.cli_result import STATUS_CODES, status_code, run_cli
from handlers.version import VERSION
from handlers.process_control import terminate_process

PACKAGES = ("PyInstaller==6.22.3",)
RELEASE_DOCUMENTS = ("README.md", "LICENSE", "NOTICE", "CHANGELOG.md")
RELEASE_NOTES = f"docs/RELEASE_NOTES_v{VERSION}.md"


DEPENDENCY_LICENSES = {
    "Atomic Red Team (MIT)": (
        "scripts/fixtures/atomic-T1033.LICENSE.txt",
        "Atomic-Red-Team.txt",
    ),
    "Invoke-AtomicRedTeam 2.3.0 (MIT)": (
        "licenses/Invoke-AtomicRedTeam.txt",
        "Invoke-AtomicRedTeam.txt",
    ),
    "powershell-yaml 0.4.12 (Apache-2.0)": (
        "licenses/powershell-yaml.txt",
        "powershell-yaml.txt",
    ),
    "YamlDotNet (MIT)": ("licenses/YamlDotNet.txt", "YamlDotNet.txt"),
}


def snapshot(root):
    paths = [
        root / name
        for name in (
            "main.py",
            "totenkahn_setup.py",
            "prepare_acceptance_release.py",
            *RELEASE_DOCUMENTS,
            "pyrightconfig.json",
            "requirements.txt",
            "requirements-quality.txt",
            *(source for source, _ in DEPENDENCY_LICENSES.values()),
        )
    ]

    for folder in ("handlers", "reporting", "displaying", "rule_condition", "scripts"):
        paths.extend(
            (
                p
                for p in (root / folder).rglob("*")
                if (
                    p.is_file()
                    and ("__pycache__" not in p.parts)
                    and (p.suffix in {".py", ".ps1", ".json", ".yaml", ".yml"})
                )
            ),
        )

    paths.extend((root / "native").glob("*.cpp"))
    docs = [p for p in (root / "docs").rglob("*.md") if p.is_file()]
    if root / RELEASE_NOTES not in docs:
        raise ValueError(f"Missing release notes for {VERSION}: {RELEASE_NOTES}")
    paths.extend(docs)

    paths.extend(
        (
            p
            for p in (root / "examples").rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        ),
    )
    paths.extend(
        (
            root / "config" / name
            for name in (
                "default.config",
                "components.json",
                "dependencies.lock.json",
                "atomic-files.lock.json",
            )
        ),
    )
    paths.extend(sorted((root / ".github/workflows").glob("*.yml")))

    return {p.relative_to(root).as_posix(): describe_file(p) for p in sorted(paths)}


def run_step(command, log, cwd, timeout=900, allowed=(0,)):
    print(f"Starting: {log.stem}; log: {log}", flush=True)
    started = time.monotonic()
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")

    with log.open("wb") as output:
        process = subprocess.Popen(
            [str(a) for a in command],
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        next_notice = 15

        try:
            while process.poll() is None:
                elapsed = time.monotonic() - started

                if elapsed > timeout:
                    raise TimeoutError(f"{log.stem} exceeded {timeout}s; see {log}")

                if elapsed >= next_notice:
                    print(f"Running: {log.stem} ({int(elapsed)}s)", flush=True)
                    next_notice += 15

                time.sleep(0.2)
        finally:
            if process.poll() is None:
                terminate_process(process)

    if process.returncode not in allowed:
        tail = log.read_text(encoding="utf-8", errors="replace")[-5000:]

        raise RuntimeError(f"{log.stem} exited {process.returncode}.\n{tail}")

    print(f"Finished: {log.stem} (exit {process.returncode})", flush=True)

    return process.returncode


def check_distribution_files(release):
    from handlers.release_manifest import collect_release_files

    marker = re.compile(rb"-----BEGIN (?:[A-Z0-9-]+ ){0,4}PRIVATE KEY-----")
    for name, path in collect_release_files(release).items():
        lower = path.name.lower()
        if (lower.endswith((".key", ".pfx", ".p12", ".pair", ".env", ".kdbx", ".jks"))
                or lower.startswith(".env.") or lower in {"id_rsa", "id_ed25519", "id_ecdsa"}):
            raise ValueError("Sensitive file in distribution: " + name)
        # Inspect text and PEM payloads even when the file has been renamed.
        if path.suffix.lower() not in {".exe", ".dll", ".pyd", ".zip", ".gz"}:
            with path.open("rb") as stream:
                tail = b""
                while chunk := stream.read(65536):
                    data = tail + chunk
                    if marker.search(data):
                        raise ValueError("Private key marker in distribution: " + name)
                    tail = data[-128:]


def package_release(root, build, baseline):
    from importlib.metadata import distributions

    expected = json.loads((build / "source-inputs.json").read_text(encoding="utf-8"))

    if snapshot(root) != expected:
        raise ValueError("Source inputs changed during the build; start a new build")

    for gate in ("quality", "source-checks"):
        gate_report = json.loads(
            (build / gate / "report.json").read_text(encoding="utf-8")
        )

        if gate_report.get("status") != "passed":
            raise ValueError("Required build gate did not pass: " + gate)

    release = build / "release"
    release.mkdir(exist_ok=False)

    for name in ("totenkahn", "totenkahn-setup"):
        bundle = build / "dist" / name

        if not (bundle / (name + ".exe")).is_file():
            raise ValueError(f"Missing executable: {name}")

        for source in bundle.iterdir():
            destination = release / source.name

            if destination.exists():
                raise ValueError(f"Executable bundle collision: {destination}")

            if source.is_dir():
                shutil.copytree(source, destination)
            else:
                shutil.copy2(source, destination)

    (release / "config").mkdir()

    for name in (
        "default.config",
        "components.json",
        "dependencies.lock.json",
        "atomic-files.lock.json",
    ):
        target = release / "config" / name
        shutil.copy2(root / "config" / name, target)
        if describe_file(target) != expected["config/" + name]:
            raise ValueError("Packaged configuration differs from reviewed input: " + name)

    (release / "config/config.json").write_text("{}\n", encoding="utf-8")
    (release / "scripts").mkdir()

    # Export only reviewed inputs, including only snapshotted Markdown under docs.
    for name, metadata in expected.items():
        relative = Path(name)
        if not (
            name in RELEASE_DOCUMENTS
            or name.startswith(("examples/", "docs/"))
            or (relative.parent == Path("scripts") and relative.suffix == ".ps1")
        ):
            continue
        target = release / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / relative, target)
        if describe_file(target) != metadata:
            raise ValueError("Packaged source differs from reviewed input: " + name)

    shutil.copy2(build / "build-environment.txt", release / "build-environment.txt")

    for gate in ("quality", "source-checks"):
        shutil.copy2(build / gate / "report.json", release / (gate + "-report.json"))

    licenses = release / "licenses"
    licenses.mkdir()
    notices = [
        "TOTENKAHN internal acceptance build. Not a production release.",
        "Inventory includes build tools as well as runtime dependencies.",
        "",
    ]

    notices.append("External integrations and their dependencies (obtained separately)")
    for component, (source, filename) in DEPENDENCY_LICENSES.items():
        target = licenses / filename
        shutil.copy2(root / source, target)
        if describe_file(target) != expected[source]:
            raise ValueError(f"License changed during packaging: {source}")
        notices.append(f"{component} — licenses/{filename}")
    notices.append("")

    for dist in sorted(distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = dist.metadata["Name"]
        notices.append(name + " " + dist.version)

        for entry in dist.files or []:
            if any(
                (
                    token in entry.name.lower()
                    for token in ("license", "copying", "notice")
                )
            ):
                source = Path(str(dist.locate_file(entry)))

                if source.is_file():
                    folder = licenses / name
                    folder.mkdir(exist_ok=True)
                    shutil.copy2(
                        source,
                        folder / (str(len(list(folder.iterdir()))) + "-" + entry.name),
                    )

    shutil.copy2(Path(sys.base_prefix) / "LICENSE.txt", licenses / "Python-LICENSE.txt")
    (release / "THIRD_PARTY_NOTICES.txt").write_text(
        "\n".join(notices) + "\n",
        encoding="utf-8",
    )
    (release / "build-provenance.json").write_text(
        json.dumps(
            {
                "purpose": "internal_windows_report_and_installer_acceptance",
                "reference_commit": baseline,
                "source_state": "Local modified source snapshot; reference commit is not an exact release revision",
                "source_files": expected,
                "inputs_unchanged_during_build": True,
                "python_version": sys.version,
                "platform": sys.platform,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    if snapshot(root) != expected:
        raise ValueError("Source inputs changed while packaging")

    check_distribution_files(release)
    write_manifest(
        release,
        build_manifest(
            release,
            version=VERSION,
            source_commit=baseline,
        ),
    )
    result = verify_release(release)

    if result["status"] != "passed":
        raise ValueError("Packaged release verification failed: " + json.dumps(result))

    return release


def main():
    parser = argparse.ArgumentParser(
        description="Build both Windows executables, package a test release and run acceptance."
    )
    parser.add_argument("--cache", type=Path, default=ROOT / ".totenkahn-package-cache")
    parser.add_argument(
        "--source-commit",
        required=True,
        help="Reference Git commit; local changes recorded separately",
    )
    parser.add_argument("--package-only", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    validate_commit(args.source_commit)

    if sys.platform != "win32":
        parser.error("Windows executables must be built and accepted on Windows")

    if sys.version_info < (3, 12):
        parser.error("Python 3.12 or newer is required")

    if args.package_only:
        print(package_release(ROOT, args.package_only, args.source_commit))

        return 0

    build = (
        ROOT
        / "build"
        / (
            "windows-"
            + datetime.now().strftime("%Y%m%d-%H%M%S")
            + "-"
            + uuid4().hex[:6]
        )
    )
    build.mkdir(parents=True)
    print(f"Build directory: {build}", flush=True)
    report = {
        "status": "error",
        "build_directory": str(build),
        "build_status": "error",
        "acceptance_status": "not_started",
        "atomic_tests_executed": 0,
    }

    try:
        (build / "source-inputs.json").write_text(
            json.dumps(snapshot(ROOT), indent=2),
            encoding="utf-8",
        )
        run_step(
            [sys.executable, "-m", "venv", build / "venv"], build / "01-venv.log", ROOT
        )
        python = build / "venv/Scripts/python.exe"
        run_step(
            [
                python,
                "-m",
                "pip",
                "--disable-pip-version-check",
                "install",
                *PACKAGES,
                "-r",
                ROOT / "requirements.txt",
                "-r",
                ROOT / "requirements-quality.txt",
            ],
            build / "02-dependencies.log",
            ROOT,
        )
        run_step([python, "-m", "pip", "check"], build / "03-pip-check.log", ROOT)
        native = ROOT / "build/native/tk_columns.dll"
        compiled = (
            run_step(
                [python, "-B", ROOT / "scripts/build_native.py"],
                build / "native-build.log",
                ROOT,
                allowed=(0,) if os.environ.get("GITHUB_ACTIONS") == "true" else (0, 3),
            )
            == 0
        )
        if compiled:
            report["native_columns"] = describe_file(native)
            run_step(
                [
                    python,
                    "-B",
                    ROOT / "scripts/benchmark_columns.py",
                    "--rows",
                    "10000",
                ],
                build / "native-parity.log",
                ROOT,
            )
        else:
            report["native_columns"] = {
                "status": "python_only",
                "reason": "C++20 compiler unavailable",
            }
            print(
                "Compiler unavailable. Packaging Python column engine only.", flush=True
            )
        run_step([python, "-m", "pip", "freeze"], build / "build-environment.txt", ROOT)
        run_step(
            [
                python,
                "-B",
                ROOT / "scripts/check_quality.py",
                "--output-dir",
                build / "quality",
            ],
            build / "04-quality.log",
            ROOT,
        )
        run_step(
            [
                python,
                "-B",
                ROOT / "scripts/check_setup_stage.py",
                "--source-only",
                "--output-dir",
                build / "source-checks",
            ],
            build / "05-source-checks.log",
            ROOT,
        )

        for name, entry, libraries in [
            ("totenkahn", "main.py", "_internal-app"),
            ("totenkahn-setup", "totenkahn_setup.py", "_internal-setup"),
        ]:
            run_step(
                [
                    python,
                    "-m",
                    "PyInstaller",
                    "--onedir",
                    *(
                        ["--add-binary", str(native) + ";."]
                        if compiled and name == "totenkahn"
                        else []
                    ),
                    "--console",
                    "--noupx",
                    "--name",
                    name,
                    "--contents-directory",
                    libraries,
                    "--distpath",
                    build / "dist",
                    "--workpath",
                    build / "work",
                    "--specpath",
                    build,
                    ROOT / entry,
                ],
                build / (name + "-build.log"),
                ROOT,
            )
            run_step(
                [build / "dist" / name / (name + ".exe"), "--help"],
                build / (name + "-help.log"),
                ROOT,
                timeout=60,
            )

        run_step(
            [
                python,
                "-B",
                Path(__file__),
                "--source-commit",
                args.source_commit,
                "--package-only",
                build,
            ],
            build / "package.log",
            ROOT,
        )
        release = build / "release"
        report.update(build_status="passed", release_dir=str(release))
        run_step(
            [
                release / "totenkahn.exe",
                "ci",
                "--config",
                release / "examples/ci/pipeline.json",
                "--output-dir",
                build / "ci",
            ],
            build / "06-executable-ci.log",
            ROOT,
        )
        report["ci_report"] = str(build / "ci/report.json")
        if compiled:
            run_step(
                [
                    python,
                    "-B",
                    ROOT / "scripts/check_ci_gates.py",
                    "--ci-dir",
                    build / "ci",
                    "--output-dir",
                    build / "gates",
                ],
                build / "ci-gates.log",
                ROOT,
            )
            report["ci_gates"] = describe_file(build / "gates/report.json")
        report["release_manifest"] = describe_file(release / "release-manifest.json")
        run_step(
            [release / "totenkahn.exe", "auto", "--help"],
            build / "06-test-help.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "test",
                "replay",
                "--rule",
                release / "examples/ci/candidate.yaml",
                "--session",
                release / "examples/regression/session",
                "-vv",
            ],
            build / "06-test-replay.log",
            ROOT,
        )
        run_step(
            [release / "totenkahn.exe", "self-test", "--help"],
            build / "06-offline-help.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "self-test",
                "operations",
                "--events",
                "1000",
                "--output-dir",
                build / "operations-smoke",
                "--json",
            ],
            build / "06-operations.log",
            ROOT,
        )
        report["operations_report"] = str(build / "operations-smoke/report.json")
        run_step(
            [
                release / "totenkahn.exe",
                "self-test",
                "capacity",
                "--sizes",
                "1000",
                "--time-budget",
                "300",
                "--max-output-mib",
                "512",
                "--output-dir",
                build / "capacity-smoke",
                "--json",
            ],
            build / "06-capacity.log",
            ROOT,
            timeout=360,
        )
        capacity = json.loads(
            (build / "capacity-smoke/report.json").read_text(encoding="utf-8")
        )
        if capacity["status"] != "passed" or capacity["completed_sizes"] != [1000]:
            raise ValueError("Frozen capacity acceptance did not complete")
        report["capacity_report"] = str(build / "capacity-smoke/report.json")
        report["test_cli_checks"] = {
            "help": "passed",
            "replay": "passed",
            "live": "not_tested",
        }
        run_step(
            [
                release / "totenkahn.exe",
                "dump",
                "import",
                release / "examples/dumps/generic.jsonl",
                "--engine",
                "native" if compiled else "python",
                "--profile",
                "generic-v1",
                "--output-dir",
                build / "evidence-smoke",
                "--json",
            ],
            build / "07-evidence-import.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "dump",
                "verify",
                build / "evidence-smoke",
                "--json",
            ],
            build / "08-evidence-verify.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "dump",
                "show",
                build / "evidence-smoke",
                "--row",
                "1",
                "--json",
            ],
            build / "09-evidence-show.log",
            ROOT,
        )
        report["evidence_report"] = str(build / "evidence-smoke/manifest.json")
        run_step(
            [
                release / "totenkahn.exe",
                "dump",
                "select",
                build / "evidence-smoke",
                "--event-type",
                "process-start",
                "--output-dir",
                build / "evidence-selection",
                "--json",
            ],
            build / "10-evidence-selection.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "dump",
                "analyze",
                build / "evidence-smoke",
                "--selection",
                build / "evidence-selection",
                "--rule",
                release / "examples/dump-analysis/rule.yaml",
                "--mapping",
                release / "examples/dump-analysis/mapping.json",
                "--output-dir",
                build / "evidence-analysis",
                "--json",
            ],
            build / "11-evidence-analysis.log",
            ROOT,
        )
        report["dump_analysis_report"] = str(build / "evidence-analysis/report.json")
        compact = build / "compact-analysis"
        run_step(
            [
                release / "totenkahn.exe",
                "dump",
                "analyze",
                build / "evidence-smoke",
                "--selection",
                build / "evidence-selection",
                "--rule",
                release / "examples/dump-analysis/rule.yaml",
                "--mapping",
                release / "examples/dump-analysis/mapping.json",
                "--report-level",
                "summary",
                "--output-dir",
                compact,
                "--json",
            ],
            build / "11-compact.log",
            ROOT,
        )
        normal = json.loads(
            (build / "evidence-analysis/report.json").read_text(encoding="utf-8")
        )
        reduced = json.loads((compact / "report.json").read_text(encoding="utf-8"))
        if (
            reduced["rules"][0]["counts"] != normal["rules"][0]["counts"]
            or reduced["rules"][0]["pages"]
        ):
            raise ValueError(
                "Compact report changed rule decisions or rendered event pages"
            )
        with (build / "evidence-analysis/rule-0001/events.jsonl").open(
            encoding="utf-8"
        ) as events:
            first = json.loads(next(events))
        run_step(
            [
                release / "totenkahn.exe",
                "dump",
                "explain",
                compact,
                "--row",
                str(first["row_id"]),
                "--json",
            ],
            build / "11-explain.log",
            ROOT,
        )
        explained = json.loads(
            (build / "11-explain.log").read_text(encoding="utf-8-sig")
        )
        if explained["record"] != first:
            raise ValueError("Compact explanation differs from the original decision")
        report["compact_analysis_report"] = str(compact / "report.json")
        run_step(
            [
                release / "totenkahn.exe",
                "case",
                "create",
                "--title",
                "Synthetic acceptance case",
                "--output-dir",
                build / "case-smoke",
                "--json",
            ],
            build / "12-case-create.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "case",
                "add",
                build / "case-smoke",
                "--dataset",
                build / "evidence-smoke",
                "--selection",
                build / "evidence-selection",
                "--json",
            ],
            build / "13-case-add.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "case",
                "note",
                build / "case-smoke",
                "--author",
                "acceptance-fixture",
                "--text",
                "Synthetic evidence only",
                "--json",
            ],
            build / "14-case-note.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "case",
                "timeline",
                build / "case-smoke",
                "--output-dir",
                build / "case-timeline",
                "--json",
            ],
            build / "15-case-timeline.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "case",
                "verify",
                build / "case-smoke",
                "--json",
            ],
            build / "16-case-verify.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "case",
                "export",
                build / "case-smoke",
                "--output",
                build / "case-export.zip",
                "--json",
            ],
            build / "17-case-export.log",
            ROOT,
        )
        report["case_timeline_report"] = str(build / "case-timeline/report.json")
        run_step(
            [
                release / "totenkahn.exe",
                "hunt",
                "define",
                build / "case-smoke",
                "--name",
                "demo-process",
                "--author",
                "acceptance-fixture",
                "--spec",
                release / "examples/hunts/demo-process.json",
                "--json",
            ],
            build / "18-hunt-define.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "hunt",
                "run",
                build / "case-smoke",
                "--name",
                "demo-process",
                "--output-dir",
                build / "hunt-smoke",
                "--json",
            ],
            build / "19-hunt-run.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "hunt",
                "scope",
                build / "hunt-smoke",
                "--by",
                "host",
                "--value",
                "synthetic-host",
                "--json",
            ],
            build / "20-hunt-scope.log",
            ROOT,
        )
        report["hunt_report"] = str(build / "hunt-smoke/report.json")
        run_step(
            [
                release / "totenkahn.exe",
                "dump",
                "import",
                release / "examples/findings/events.jsonl",
                "--profile",
                "generic-v1",
                "--output-dir",
                build / "finding-evidence",
                "--json",
            ],
            build / "21-finding-import.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "case",
                "create",
                "--title",
                "Reviewed fixture findings",
                "--output-dir",
                build / "finding-case",
                "--json",
            ],
            build / "22-finding-case.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "case",
                "add",
                build / "finding-case",
                "--dataset",
                build / "finding-evidence",
                "--label",
                "fixture",
                "--json",
            ],
            build / "23-finding-attach.log",
            ROOT,
        )

        for name, row, expected in [
            ("positive", "1", "match"),
            ("negative", "2", "no-match"),
        ]:
            run_step(
                [
                    release / "totenkahn.exe",
                    "finding",
                    "add",
                    build / "finding-case",
                    "--name",
                    name,
                    "--title",
                    "Reviewed synthetic " + name,
                    "--author",
                    "acceptance-fixture",
                    "--reason",
                    "Explicit fixture expectation",
                    "--expect",
                    expected,
                    "--attachment",
                    "fixture",
                    "--row",
                    row,
                    "--json",
                ],
                build / ("24-finding-" + name + ".log"),
                ROOT,
            )

        run_step(
            [
                release / "totenkahn.exe",
                "finding",
                "export",
                build / "finding-case",
                "--name",
                "positive",
                "--name",
                "negative",
                "--baseline",
                release / "examples/findings/baseline.yaml",
                "--candidate",
                release / "examples/findings/candidate.yaml",
                "--mapping",
                release / "examples/dump-analysis/mapping.json",
                "--output-dir",
                build / "finding-bundle",
                "--json",
            ],
            build / "25-finding-export.log",
            ROOT,
        )
        run_step(
            [
                release / "totenkahn.exe",
                "ci",
                "--config",
                build / "finding-bundle/pipeline.json",
                "--output-dir",
                build / "finding-ci",
            ],
            build / "26-finding-ci.log",
            ROOT,
        )
        positive = json.loads(
            (build / "finding-ci/report.json").read_text(encoding="utf-8")
        )

        if positive["status"] != "passed" or positive["jobs"][0]["counts"] != {
            "regressed": 0,
            "not_met": 0,
            "insufficient": 0,
            "cases": 2,
        }:
            raise ValueError(
                "Finding CI fixture did not prove both reviewed expectations"
            )

        negative_config = json.loads(
            (build / "finding-bundle/pipeline.json").read_text(encoding="utf-8")
        )
        negative_config["jobs"][0].update(
            suite=str(build / "finding-bundle/suite.json"),
            baseline=str(build / "finding-bundle/baseline.yaml"),
            candidate=str(release / "examples/findings/regressed.yaml"),
        )
        (build / "finding-negative.json").write_text(
            json.dumps(negative_config, indent=2), encoding="utf-8"
        )
        run_step(
            [
                release / "totenkahn.exe",
                "ci",
                "--config",
                build / "finding-negative.json",
                "--output-dir",
                build / "finding-negative-ci",
            ],
            build / "27-finding-negative-gate.log",
            ROOT,
            allowed=(1,),
        )
        negative = json.loads(
            (build / "finding-negative-ci/report.json").read_text(encoding="utf-8")
        )

        if (
            negative["status"] != "failed"
            or negative["jobs"][0]["counts"]["regressed"] != 1
        ):
            raise ValueError(
                "Finding negative control did not reject the intentional rule regression"
            )

        report["finding_ci_report"] = str(build / "finding-ci/report.json")
        report["finding_negative_control"] = {
            "status": "passed",
            "expected_ci_status": "failed",
            "report": str(build / "finding-negative-ci/report.json"),
        }

        source_checks = {}

        for source_name, filename, profile in (
            ("windows", "security.xml", None),
            ("splunk", "splunk.jsonl", "splunk-raw-windows-v1"),
            ("conflict", "conflict.jsonl", "splunk-raw-windows-v1"),
        ):
            dataset = build / ("source-" + source_name)
            arguments = [
                release / "totenkahn.exe",
                "dump",
                "import",
                release / "examples/source-readiness" / filename,
                "--output-dir",
                dataset,
                "--json",
            ]

            if profile:
                arguments += ["--profile", profile]

            run_step(arguments, build / ("28-source-" + source_name + ".log"), ROOT)

            for preflight in (True, False):
                name = source_name + ("-preflight" if preflight else "-analysis")
                output = build / ("source-" + name)
                arguments = [
                    release / "totenkahn.exe",
                    "dump",
                    "analyze",
                    dataset,
                    "--rule",
                    release / "examples/source-readiness/rule.yaml",
                    "--output-dir",
                    output,
                    "--json",
                ]

                if preflight:
                    arguments += ["--preflight"]

                run_step(
                    arguments,
                    build / ("29-source-" + name + ".log"),
                    ROOT,
                    allowed=(3,) if source_name == "conflict" else (0,),
                )
                checked = json.loads(
                    (output / "report.json").read_text(encoding="utf-8")
                )
                item = checked["rules"][0]
                expected = 0 if source_name == "conflict" else 1

                if item["readiness"]["fully_evaluable"] != expected:
                    raise ValueError(
                        "Frozen source readiness did not match the fixture"
                    )

                if not preflight and item["counts"] != (
                    {"insufficient_data": 1}
                    if source_name == "conflict"
                    else {"match": 1}
                ):
                    raise ValueError("Frozen source parity or conflict control failed")

                if preflight and (output / "rule-0001/events.jsonl").exists():
                    raise ValueError("Preflight unexpectedly evaluated events")

                source_checks[name] = str(output / "report.json")

        report["source_readiness_reports"] = source_checks

        input_checks = {}

        for filename in (
            "events.csv",
            "events.tsv",
            "events.csv.gz",
            "events.jsonl.gz",
        ):
            name = filename.replace(".", "-")
            dataset = build / ("input-" + name)
            run_step(
                [
                    release / "totenkahn.exe",
                    "dump",
                    "import",
                    release / "examples/input-values" / filename,
                    "--profile",
                    "generic-v1",
                    "--output-dir",
                    dataset,
                    "--json",
                ],
                build / ("30-input-" + name + ".log"),
                ROOT,
            )
            run_step(
                [release / "totenkahn.exe", "dump", "verify", dataset, "--json"],
                build / ("31-input-verify-" + name + ".log"),
                ROOT,
            )
            output = build / ("input-analysis-" + name)
            run_step(
                [
                    release / "totenkahn.exe",
                    "dump",
                    "analyze",
                    dataset,
                    "--rule",
                    release / "examples/input-values/rule.yaml",
                    "--mapping",
                    release / "examples/input-values/mapping.json",
                    "--output-dir",
                    output,
                    "--json",
                ],
                build / ("32-input-analysis-" + name + ".log"),
                ROOT,
                allowed=(3,),
            )
            checked = json.loads((output / "report.json").read_text(encoding="utf-8"))

            if checked["rules"][0]["counts"] != {
                "match": 1,
                "no_match": 1,
                "insufficient_data": 1,
            }:
                raise ValueError("Frozen input format/value operator control failed")

            if checked["rules"][0]["readiness"]["fully_evaluable"] != 2:
                raise ValueError("Frozen input suitability control failed")

            input_checks[filename] = str(output / "report.json")

        report["input_value_reports"] = input_checks

        run_step(
            [
                release / "totenkahn.exe",
                "self-test",
                "multihost",
                "--output-dir",
                build / "multihost-smoke",
                "--json",
            ],
            build / "33-multihost-smoke.log",
            ROOT,
        )
        multi = json.loads(
            (build / "multihost-smoke/report.json").read_text(encoding="utf-8")
        )
        if (
            multi["status"] != "passed"
            or len(multi["checks"]) != 6
            or any(c["status"] != "passed" for c in multi["checks"])
        ):
            raise ValueError("Frozen multi-host evidence acceptance failed")
        report["multihost_report"] = str(build / "multihost-smoke/report.json")
        run_step(
            [
                release / "totenkahn.exe",
                "self-test",
                "rules",
                "--output-dir",
                build / "rules-smoke",
                "--json",
            ],
            build / "34-rules-smoke.log",
            ROOT,
        )
        semantic = json.loads(
            (build / "rules-smoke/report.json").read_text(encoding="utf-8")
        )
        if (
            semantic["status"] != "passed"
            or len(semantic["checks"]) != 14
            or any(c["status"] != "passed" for c in semantic["checks"])
        ):
            raise ValueError("Frozen rule semantic acceptance failed")
        report["rule_contract_report"] = str(build / "rules-smoke/report.json")
        run_step(
            [
                release / "totenkahn.exe",
                "self-test",
                "scenarios",
                "--output-dir",
                build / "scenarios-smoke",
                "--json",
            ],
            build / "35-scenarios-smoke.log",
            ROOT,
        )
        scenarios = json.loads(
            (build / "scenarios-smoke/report.json").read_text(encoding="utf-8")
        )
        if (
            scenarios["status"] != "passed"
            or len(scenarios["checks"]) != 8
            or any(c["status"] != "passed" for c in scenarios["checks"])
        ):
            raise ValueError("Frozen scenario acceptance failed")
        report["scenario_report"] = str(build / "scenarios-smoke/report.json")
        run_step(
            [
                release / "totenkahn.exe",
                "self-test",
                "alerts",
                "--output-dir",
                build / "alerts-smoke",
                "--json",
            ],
            build / "36-alerts-smoke.log",
            ROOT,
        )
        alerts = json.loads(
            (build / "alerts-smoke/report.json").read_text(encoding="utf-8")
        )
        if (
            alerts["status"] != "passed"
            or len(alerts["checks"]) != 12
            or any(c["status"] != "passed" for c in alerts["checks"])
        ):
            raise ValueError("Frozen actual-alert contract controls failed")
        report["alert_contract_report"] = str(build / "alerts-smoke/report.json")

        code = run_step(
            [
                python,
                "-u",
                "-B",
                ROOT / "scripts/check_setup_stage.py",
                "--cache",
                args.cache.resolve(),
                "--release-dir",
                release,
                "--portable",
                "--output-dir",
                build / "acceptance",
            ],
            build / "acceptance.log",
            ROOT,
            timeout=3600,
            allowed=(0, 1, 2, 3, 130),
        )
        acceptance = json.loads(
            (build / "acceptance/report.json").read_text(encoding="utf-8")
        )
        expected_codes = STATUS_CODES

        if expected_codes.get(acceptance["status"]) != code:
            raise ValueError("Acceptance status and exit code disagree")

        report.update(
            status=acceptance["status"],
            acceptance_status=acceptance["status"],
            limitations=acceptance.get("limitations", []),
            acceptance_report=str(build / "acceptance/report.json"),
            release_dir=str(release),
        )
    except KeyboardInterrupt:
        report.update(
            status="interrupted",
            reason="Build interrupted; partial artifacts and logs retained",
        )
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as exc:
        report.update(status="error", error_type=type(exc).__name__, reason=str(exc))

    path = build / "build-report.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"Build report: {path}")

    return status_code(report["status"])


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
