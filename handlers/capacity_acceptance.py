from reporting import atomic_write
from handlers.process_control import finish_worker
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

from handlers.resource_budget import directory_bytes, positive_integer, process_rss
from handlers.evidence import save_import_manifest
from reporting.offline_report import document, value_html


def supervise(
    command, folder, *, seconds, rss_mib, output_mib, free_mib, usage_root=None
):
    folder = Path(folder)
    usage_root = Path(usage_root) if usage_root else folder
    folder.mkdir(parents=True, exist_ok=False)
    result = {
        "status": "running",
        "exit_code": None,
        "peak_sampled_rss_bytes": 0,
        "rss_samples": 0,
        "max_observed_output_bytes": 0,
        "reason": None,
    }
    started = time.monotonic()
    process = None
    try:
        with (folder / "stdout.txt").open("wb") as stdout, (folder / "stderr.txt").open(
            "wb"
        ) as stderr:
            process = subprocess.Popen(
                [str(x) for x in command],
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
            )
        announced = 0
        while True:
            code = process.poll()
            elapsed = time.monotonic() - started
            rss = process_rss(process.pid) if code is None else None
            size = directory_bytes(usage_root)
            free = shutil.disk_usage(folder).free
            if rss is not None:
                result["rss_samples"] += 1
                result["peak_sampled_rss_bytes"] = max(
                    result["peak_sampled_rss_bytes"], rss
                )
            result["max_observed_output_bytes"] = max(
                result["max_observed_output_bytes"], size
            )
            breaches = []
            if elapsed > seconds:
                breaches.append("time_budget_seconds")
            if rss is not None and rss > rss_mib * 1024**2:
                breaches.append("sampled_worker_rss_mib")
            if size > output_mib * 1024**2:
                breaches.append("logical_output_mib")
            if free < free_mib * 1024**2:
                breaches.append("minimum_free_mib")
            if breaches:
                result.update(status="resource_limited", reason=", ".join(breaches))
                break
            if code is not None:
                result.update(
                    status="passed" if code == 0 else "error", exit_code=code
                )
                if code == 0 and not result["rss_samples"]:
                    result.update(
                        status="needs_verification",
                        reason="Worker RSS could not be measured",
                    )
                break
            if elapsed - announced >= 10:
                print(
                    f"Capacity worker: {elapsed:.0f}s; output {size / 1024**2:.1f} MiB; peak sampled RSS {result['peak_sampled_rss_bytes'] / 1024**2:.1f} MiB",
                    file=sys.stderr,
                    flush=True,
                )
                announced = elapsed
            time.sleep(0.25)
    except KeyboardInterrupt:
        result.update(
            status="interrupted", reason="Operator cancelled capacity acceptance"
        )
    except (OSError, ValueError) as exc:
        result.update(status="error", reason=str(exc))
    finally:
        if process is not None:
            try:
                result["exit_code"] = finish_worker(
                    process, folder / "stdout.txt", folder / "stderr.txt"
                )
            except (OSError, RuntimeError) as exc:
                result["stop_reason"] = result["reason"]
                result.update(status="error", reason=str(exc), exit_code=process.returncode)
        result["seconds"] = round(time.monotonic() - started, 3)
        atomic_write.write_json(
            folder / "supervisor.json", result, newline=False, ensure_ascii=True
        )
    return result


def run_capacity(
    project,
    output,
    *,
    sizes=None,
    seconds=900,
    rss_mib=1024,
    output_mib=2048,
    free_mib=256,
):
    sizes = [1000, 10000] if sizes is None else sizes
    if (
        not isinstance(sizes, list)
        or not 1 <= len(sizes) <= 5
        or any(type(n) is not int or not 1000 <= n <= 1000000 for n in sizes)
        or sorted(set(sizes)) != sizes
    ):
        raise ValueError(
            "sizes must contain 1..5 increasing unique event counts from 1000 to 1000000"
        )
    for key, value in [
        ("seconds", seconds),
        ("rss_mib", rss_mib),
        ("output_mib", output_mib),
        ("free_mib", free_mib),
    ]:
        positive_integer(value, key)
        if value is None:
            raise ValueError(f"{key} is required")
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {
        "schema_version": 1,
        "status": "running",
        "scope": "synthetic_capacity_and_reliability_not_live_readiness",
        "samples": [],
        "budgets": {
            "worker_seconds": seconds,
            "worker_rss_mib": rss_mib,
            "total_output_mib": output_mib,
            "minimum_free_mib": free_mib,
        },
        "atomic_tests_executed": 0,
        "limitations": [
            "RSS is sampled for the worker process, not its process tree or system-wide memory; peaks between samples can be missed.",
            "Budgets are sampled stop conditions, not OS-enforced quotas. Final diagnostics require additional disk space.",
            "Output bytes are logical file sizes; filesystem allocation and external temporary files are excluded.",
            "Killed workers retain partial artifacts, which must not be interpreted as completed evidence. No automatic deletion or resume is performed.",
            "Recovery reindexes verified retained originals into a new dataset; no row-offset resume or reconstruction of uncopied data.",
            "Results describe this machine, input shape and software snapshot; no universal SLA or production capacity claim.",
        ],
    }

    def save():
        save_import_manifest(output, report)
        atomic_write.write_json(output / "report.json", report, newline=False, ensure_ascii=True)
        atomic_write.write_text(
            output / "report.html",
            document(
                "Capacity acceptance",
                "<h1>Capacity and operational reliability</h1>" + value_html(report),
            ),
        )

    save()
    command = (
        [sys.executable]
        if getattr(sys, "frozen", False)
        else [sys.executable, "-B", str(Path(project) / "main.py")]
    )
    try:
        for index, count in enumerate(sizes, 1):
            if shutil.disk_usage(output).free < free_mib * 1024**2:
                report.update(
                    status="needs_verification",
                    reason="Free disk reserve is unavailable before worker start",
                )
                break
            folder = output / f"sample-{index:02d}-{count}"
            child_output = folder / "operations"
            measured = supervise(
                [
                    *command,
                    "self-test",
                    "operations",
                    "--events",
                    str(count),
                    "--output-dir",
                    str(child_output),
                    "--json",
                ],
                folder,
                seconds=seconds,
                rss_mib=rss_mib,
                output_mib=output_mib,
                free_mib=free_mib,
                usage_root=output,
            )
            sample = {
                "events": count,
                "supervision": measured,
                "operations_report": child_output.relative_to(output).as_posix()
                + "/report.json",
            }
            if measured["status"] == "passed":
                child = json.loads(
                    (child_output / "report.json").read_text(encoding="utf-8")
                )
                sample["metrics"] = child["metrics"]
                sample["checks"] = child["checks"]
                if (
                    child["status"] != "passed"
                    or not child["checks"]
                    or any(c["status"] != "passed" for c in child["checks"])
                ):
                    measured.update(
                        status="error", reason="Worker semantic checks did not pass"
                    )
            report["samples"].append(sample)
            save()
            if measured["status"] != "passed":
                report["status"] = (
                    "interrupted"
                    if measured["status"] == "interrupted"
                    else (
                        "needs_verification"
                        if measured["status"]
                        in ("resource_limited", "needs_verification")
                        else "error"
                    )
                )
                report["reason"] = (
                    measured["reason"] or "Worker failed; inspect retained logs"
                )
                break
        else:
            report["status"] = "passed"
    except KeyboardInterrupt:
        report.update(status="interrupted", reason="Capacity acceptance interrupted")
    except (OSError, ValueError, KeyError) as exc:
        if getattr(exc, "report_target", None):
            raise
        report.update(status="error", reason=str(exc))
    report["completed_sizes"] = [
        s["events"]
        for s in report["samples"]
        if s["supervision"]["status"] == "passed"
    ]
    save()
    return report
