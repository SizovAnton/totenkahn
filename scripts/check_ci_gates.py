"""Offline cross-platform campaign, performance and evidence checks."""

import argparse
import json
import math
import os
from pathlib import Path
import secrets
from statistics import median
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from handlers.ci import assess, load_config, run_ci
from handlers.dump_readers import DECODER
from handlers.evidence import file_hash, import_dump
from reporting.regression import classify_comparison
from scripts.benchmark_columns import run

ROWS = 10000
MODES = ("python", "native", "auto")
MAX_RATIO = 1.5
MAX_SECONDS = 10


def read(path):
    return DECODER.decode(path.read_text(encoding="utf-8-sig"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_detection(folder, config_path):
    report = read(folder / "report.json")
    config = load_config(config_path)
    require(
        type(report.get("schema_version")) is int
        and report["schema_version"] == 1
        and report["report_type"] == "ci"
        and report["status"] == "passed"
        and report["atomic_tests_executed"] == 0,
        "Invalid CI report or status",
    )
    require(
        report["config_sha256"] == file_hash(config_path)
        and config["gates"] == report["gates"],
        "CI configuration changed",
    )
    for name in ("report.html", "junit.xml"):
        require(
            file_hash(folder / name) == report["artifacts"][name],
            f"Changed CI artifact {name}",
        )
    total = 0
    for job, expected in zip(report["jobs"], config["jobs"], strict=True):
        require(
            job["id"] == expected["id"]
            and job["status"] == "passed"
            and not job["violations"],
            "Unexpected CI job",
        )
        for key, digest in (("json", "report_sha256"), ("html", "html_sha256")):
            path = (folder / job[key]).resolve()
            require(
                path.is_relative_to(folder.resolve())
                and file_hash(path) == job[digest],
                "Missing or changed regression evidence",
            )
        detail = read(folder / job["json"])
        require(
            type(detail["schema_version"]) is int
            and detail["schema_version"] == 1
            and detail["report_type"] == "regression"
            and detail["status"] == "completed"
            and detail["cases"] == job["cases"],
            "Incompatible regression evidence",
        )
        require(
            sorted(c["case_id"] for c in detail["cases"]) == ["negative", "positive"],
            "Missing positive or negative control",
        )
        for case in detail["cases"]:
            require(
                case["comparison"]
                == classify_comparison(case["baseline"], case["candidate"])
                in ("improved", "unchanged_met"),
                "Unconfirmed candidate",
            )
        counts, violations = assess(detail, config["gates"])
        require(counts == job["counts"] and not violations, "Inconsistent case totals")
        total += counts["cases"]
    return dict(
        status="passed", cases=total, report_sha256=file_hash(folder / "report.json")
    )


def performance(samples):
    require(len(samples) == 3, "Three measurements required")
    times: dict[str, list[float]] = {mode: [] for mode in MODES}
    for sample in samples:
        results = sample["results"]
        require(
            sample["rows"] == ROWS and set(results) == set(MODES),
            "Invalid benchmark coverage",
        )
        for name, item in results.items():
            require(
                item["selected"] == ROWS // 2
                and item["digest"] == results["python"]["digest"],
                "Different selected rows",
            )
            require(
                item["native_rows"] == (0 if name == "python" else ROWS * 2),
                "Missing engine coverage",
            )
            values = [item[k] for k in ("quality_seconds", "filter_seconds")]
            require(
                all(
                    type(v) in (float, int) and math.isfinite(v) and v > 0
                    for v in values
                ),
                "Invalid timing",
            )
            times[name].append(sum(values))
    seconds = {k: median(v) for k, v in times.items()}
    for mode, value in seconds.items():
        require(
            value <= MAX_SECONDS and value <= seconds["python"] * MAX_RATIO,
            f"{mode} exceeds performance budget ({value:.3f}s, Python {seconds['python']:.3f}s)",
        )
    return dict(
        status="passed",
        rows=ROWS,
        median_seconds=seconds,
        max_seconds=MAX_SECONDS,
        max_python_ratio=MAX_RATIO,
    )


def campaign_control():
    from scripts.check_fleet import Local
    from handlers.campaign import create, inspect_campaign
    from handlers.fleet import Fleet
    from handlers.fleet_worker import approve, poll
    from handlers.offline_acceptance import fixture_files

    with tempfile.TemporaryDirectory() as work, patch.dict(
        os.environ, TOTENKAHN_HOME=work
    ):
        root = Path(work)
        store = Fleet(root / "controller")
        fixtures = root / "fixtures"
        fixture_files(fixtures)
        lines = (fixtures / "events.jsonl").read_bytes().splitlines()
        clients = []
        steps = []
        for i, (node, expect) in enumerate((("alpha", "match"), ("beta", "no_match"))):
            key = root / (node + ".key")
            key.write_bytes(secrets.token_bytes(32))
            key.chmod(0o600)
            pin = secrets.token_hex(32)
            store.register(node, pin, key)
            clients.append(Local(store, node, key.read_bytes(), pin))
            source = root / (node + ".jsonl")
            source.write_bytes(lines[i] + b"\n")
            dataset = root / node
            import_dump(ROOT, source, dataset, profile="generic-v1")
            approve(
                node,
                "local",
                dataset,
                fixtures / "baseline.yaml",
                fixtures / "mapping.json",
            )
            steps.append(
                dict(
                    id=node,
                    node=node,
                    profile="local",
                    operation="analyze",
                    expect=expect,
                )
            )
        cid = create(store, {"steps": steps})
        config = ROOT / "examples/ci/pipeline.json"
        pending = run_ci(config, root / "pending", cid)
        require(pending["status"] == "needs_verification", "Pending campaign accepted")
        for client in clients:
            poll(ROOT, client, 60)
        inspect_campaign(store, cid)
        good = run_ci(config, root / "good", cid)
        require(good["status"] == "passed", "Positive campaign failed")
        job = good["jobs"][-1]
        observed = {k: v["observed"] for k, v in job["steps"].items()}
        require(
            observed == {"alpha": "match", "beta": "no_match"},
            "Unexpected campaign decisions",
        )
        bad = create(store, {"steps": [dict(steps[0], expect="no_match")]})
        poll(ROOT, clients[0], 60)
        inspect_campaign(store, bad)
        negative = run_ci(config, root / "negative", bad)
        control = negative["jobs"][-1]
        require(
            negative["status"] == "failed"
            and control["steps"]["alpha"]["processing"] == "passed"
            and control["detection_expectation"] == "not_met",
            "Deliberate detection mismatch was not rejected",
        )
        return dict(
            status="passed",
            observed=observed,
            pending=pending["status"],
            negative=negative["status"],
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ci-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=False)
    checks: dict = {}
    report: dict = dict(
        schema_version=1,
        status="error",
        checks=checks,
        scope="Synthetic offline evidence only",
    )
    for name, check in [
        (
            "detection",
            lambda: verify_detection(args.ci_dir, ROOT / "examples/ci/pipeline.json"),
        ),
        ("campaign", campaign_control),
        ("performance", lambda: performance(report["samples"])),
    ]:
        try:
            if name == "performance":
                report["samples"] = [run(ROWS, 4) for _ in range(3)]
            checks[name] = check()
        except Exception as exc:
            checks[name] = dict(
                status="failed", reason=str(exc), error_type=type(exc).__name__
            )
        print(name, checks[name], flush=True)
    report["status"] = (
        "passed" if all(c["status"] == "passed" for c in checks.values()) else "failed"
    )
    (args.output_dir / "report.json").write_text(
        json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
    )
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
