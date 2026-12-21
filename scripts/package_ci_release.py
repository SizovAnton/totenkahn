import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.release_manifest import (
    verify_release,
    load_manifest,
    describe_file,
    validate_commit,
)
from handlers.component_inventory import reject_duplicate_keys, reject_json_constant
from handlers.cli_result import run_cli


def read_report(path):
    return json.loads(
        path.read_text(encoding="utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_json_constant,
    )


def verify_candidate(build, report, acceptance, expected_commit):
    from scripts.build_windows_acceptance import snapshot
    from scripts.check_ci_gates import performance, verify_detection, require
    from handlers.version import VERSION

    release = build / "release"
    manifest = load_manifest(release)
    validate_commit(expected_commit)
    require(
        manifest["source_commit"] == expected_commit and manifest["version"] == VERSION,
        "Unexpected source commit or version",
    )
    require(
        report.get("release_manifest")
        == describe_file(release / "release-manifest.json"),
        "Manifest differs from tested build",
    )
    provenance = read_report(release / "build-provenance.json")
    inputs = read_report(build / "source-inputs.json")
    require(
        provenance["reference_commit"] == expected_commit
        and provenance["inputs_unchanged_during_build"] is True
        and provenance["source_files"] == inputs == snapshot(ROOT),
        "Source provenance mismatch",
    )
    require(
        report.get("atomic_tests_executed")
        == acceptance.get("atomic_tests_executed")
        == 0,
        "Unexpected execution scope",
    )
    require(
        report.get("limitations") == acceptance["limitations"]
        and bool(acceptance["limitations"])
        == (acceptance["status"] == "passed_with_warnings"),
        "Inconsistent acceptance limitations",
    )
    core = acceptance["checks"]["windows_release"]
    require(
        core["core_status"] == "passed" and core["release_unchanged"] is True,
        "Portable acceptance incomplete",
    )
    for folder in ("quality", "source-checks"):
        require(
            read_report(build / folder / "report.json")["status"] == "passed"
            and describe_file(build / folder / "report.json")
            == describe_file(release / (folder + "-report.json")),
            folder + " failed or differs from release",
        )
    regression = read_report(build / "source-checks/report.json")["checks"][
        "regression"
    ]
    require(
        regression == acceptance["checks"]["regression"]
        and regression["status"] == "passed"
        and regression["tests"] > 0
        and not any(regression[k] for k in ("errors", "failures", "skipped")),
        "Incomplete source regression",
    )
    gate_path = build / "gates/report.json"
    require(
        report.get("ci_gates") == describe_file(gate_path),
        "Missing or changed gate evidence",
    )
    gates = read_report(gate_path)
    require(
        type(gates["schema_version"]) is int
        and gates["schema_version"] == 1
        and gates["status"] == "passed",
        "Incompatible gate report",
    )
    checks = gates["checks"]
    require(
        checks["performance"] == performance(gates["samples"]),
        "Inconsistent performance evidence",
    )
    require(
        checks["campaign"]
        == dict(
            status="passed",
            observed={"alpha": "match", "beta": "no_match"},
            pending="needs_verification",
            negative="failed",
        ),
        "Campaign controls failed",
    )
    require(
        checks["detection"]
        == verify_detection(build / "ci", ROOT / "examples/ci/pipeline.json"),
        "Detection evidence changed",
    )
    negative = read_report(build / "finding-negative-ci/report.json")
    require(
        negative["status"] == "failed"
        and isinstance(negative.get("jobs"), list)
        and len(negative["jobs"]) == 1
        and negative["jobs"][0]["counts"]["regressed"] == 1,
        "Missing negative control",
    )
    require(
        read_report(build / "finding-ci/report.json")["status"] == "passed",
        "Finding gate failed",
    )


def verify_archive(archive, release, manifest_hash):
    expected = {
        item["path"]: item["sha256"] for item in load_manifest(release)["files"]
    }
    expected["release-manifest.json"] = manifest_hash
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        if len(names) != len(expected) or set(names) != set(expected):
            raise ValueError(
                "Archive contains missing, duplicate or unexpected entries"
            )
        for name in names:
            digest = sha256()
            with bundle.open(name) as stream:
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
            if digest.hexdigest() != expected[name]:
                raise ValueError("Archive content mismatch: " + name)


def copy_reports(source, target, *, ignore=None):
    from handlers.installation import plain_path

    source = plain_path(source)
    entries = list(source.iterdir())
    skipped = ignore(source, [p.name for p in entries]) if ignore else set()
    target.mkdir()
    for entry in entries:
        if entry.name in skipped:
            continue
        path = plain_path(entry)
        if path.is_dir():
            copy_reports(path, target / path.name, ignore=ignore)
        elif (
            not path.is_file()
            or path.stat().st_nlink != 1
            or path.name.lower().endswith(
                (".key", ".pem", ".pfx", ".p12", ".pair", ".env")
            )
        ):
            raise ValueError("Unsafe CI report file")
        else:
            shutil.copy2(path, target / path.name)


def package(build, output, *, expected_commit=None):
    build, output = (Path(build).resolve(), Path(output).resolve())
    report = read_report(build / "build-report.json")

    if (report.get("build_status") != "passed") or (
        report.get("status") not in ("passed", "passed_with_warnings")
    ):
        raise ValueError("Build/core acceptance did not pass")

    acceptance = read_report(build / "acceptance/report.json")

    if (report.get("acceptance_status") != acceptance["status"]) or (
        report["status"] != acceptance["status"]
    ):
        raise ValueError("Build/acceptance status mismatch")

    ci = read_report(build / "ci/report.json")

    if ci.get("status") != "passed":
        raise ValueError("Executable CI gate did not pass")

    release = build / "release"

    if verify_release(release)["status"] != "passed":
        raise ValueError("Release integrity failed")

    manifest_hash = describe_file(release / "release-manifest.json")["sha256"]
    source_commit = load_manifest(release)["source_commit"]
    try:
        verify_candidate(
            build,
            report,
            acceptance,
            source_commit if expected_commit is None else expected_commit,
        )
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise ValueError(f"Incomplete candidate evidence: {exc}") from exc
    output.mkdir(parents=True, exist_ok=False)
    archive = output / "totenkahn-windows-candidate.zip"

    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(release.rglob("*")):
            if path.is_file():
                bundle.write(path, path.relative_to(release).as_posix())

    if verify_release(release)["status"] != "passed":
        raise ValueError("Release changed during export")

    verify_archive(archive, release, manifest_hash)
    for folder in ("quality", "source-checks", "gates"):
        copy_reports(build / folder, output / folder)
    shutil.copy2(build / "source-inputs.json", output / "source-inputs.json")

    shutil.copy2(build / "build-report.json", output / "build-report.json")
    copy_reports(
        build / "acceptance",
        output / "acceptance",
        ignore=shutil.ignore_patterns("user-data", "installed"),
    )
    copy_reports(build / "ci", output / "ci")

    for name in (
        "operations-smoke",
        "capacity-smoke",
        "compact-analysis",
        "multihost-smoke",
        "rules-smoke",
        "scenarios-smoke",
        "alerts-smoke",
        "evidence-smoke",
        "evidence-selection",
        "evidence-analysis",
        "case-smoke",
        "case-timeline",
        "hunt-smoke",
        "finding-evidence",
        "finding-case",
        "finding-bundle",
        "finding-ci",
        "finding-negative-ci",
        "source-windows",
        "source-splunk",
        "source-conflict",
        "source-windows-preflight",
        "source-windows-analysis",
        "source-splunk-preflight",
        "source-splunk-analysis",
        "source-conflict-preflight",
        "source-conflict-analysis",
    ):
        if (build / name).is_dir():
            copy_reports(build / name, output / name)

    for path in sorted(build.glob("input-*")):
        if path.is_dir():
            copy_reports(path, output / path.name)

    (output / "SHA256SUMS").write_text(
        describe_file(archive)["sha256"] + "  " + archive.name + "\n",
        encoding="ascii",
    )
    (output / "README.txt").write_text(
        """Internal Windows candidate, not a final live-certified release.
Extract the entire ZIP; do not copy totenkahn.exe alone.
Read build-report.json and acceptance/report.json for optional dependency limitations.
CI results are under ci/. No Atomic tests were executed by this pipeline.
RELEASE_SHA256SUMS identifies the release manifest for delivery stage/test/activate.
Review delivery-review.json and docs/CONTROLLED_DELIVERY.md inside the release.
First run prepares base modules only; selected test assets require explicit preparation.
""",
        encoding="utf-8",
    )

    (output / "RELEASE_SHA256SUMS").write_text(
        manifest_hash + "  release-manifest.json\n", encoding="ascii"
    )
    (output / "delivery-review.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "release_id": manifest_hash,
                "source_commit": source_commit,
                "gates": read_report(output / "gates/report.json")["checks"],
                "build_status": report["build_status"],
                "acceptance_status": report["acceptance_status"],
                "ci_status": ci["status"],
                "limitations": report.get("limitations", []),
                "scope": "Internal candidate; offline delivery acceptance and operator review required before activation",
                "publisher_authentication": "Not provided by SHA-256; obtain expected hashes from the reviewed build run",
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    return archive


def main():
    parser = argparse.ArgumentParser(
        description="Export a verified Windows candidate and its reports; never publish remotely."
    )
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--expected-commit", help="Require the reviewed full Git SHA")
    args = parser.parse_args()
    print(
        package(args.build_dir, args.output_dir, expected_commit=args.expected_commit)
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
