"""Local allowlist and isolated processing of previously imported evidence."""

from datetime import datetime, timezone
import hashlib
from uuid import uuid4
from http.client import HTTPException
import hmac

import os
from handlers.file_operations import replace_file
from pathlib import Path
import sys
import time
import subprocess

from handlers.columns import Columns
from handlers.process_control import finish_worker
from handlers.dump_analysis import analyze_dump
from handlers.evidence import file_hash, verify_dataset
from handlers.fleet import (
    PAGE_SIZE,
    MAX_PROFILES,
    token,
    identifier,
    valid_task,
    tag,
    encode,
    validate_summary,
)
from handlers.fleet_transport import ExchangeDenied, decode
from handlers.installation import plain_path, installation_lock
from handlers.runtime_paths import data_root
from handlers.workload import Workload, participation


def local_root(node):
    return plain_path(data_root() / "executors" / token(node))


def save(path, value):
    temporary = plain_path(path.with_suffix(f".{uuid4().hex}.tmp"))
    with temporary.open("xb") as stream:
        stream.write(encode(value))
        stream.flush()
        os.fsync(stream.fileno())
    replace_file(temporary, path)


def pin(path):
    path = plain_path(path)
    return dict(path=str(path), sha256=file_hash(path))


def approve(node, profile, dataset, rule=None, mapping=None):
    if mapping and not rule:
        raise ValueError("Mapping requires a local rule")
    folder = local_root(node) / "profiles" / token(profile)
    info = {"manifest": pin(dataset / "manifest.json")}
    if rule:
        info["rule"] = pin(rule)
    if mapping:
        info["mapping"] = pin(mapping)
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    save(folder / "policy.json", info)
    return info


def policy(node, profile):
    path = plain_path(local_root(node) / "profiles" / token(profile) / "policy.json")
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Local policy exceeds 64 KiB")
    info = decode(raw)
    if not isinstance(info, dict) or set(info) not in (
        {"manifest"},
        {"manifest", "rule"},
        {"manifest", "rule", "mapping"},
    ):
        raise PermissionError("Invalid local approval")
    for item in info.values():
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "sha256"}
            or not Path(item["path"]).is_absolute()
        ):
            raise PermissionError("Invalid local input pin")
    if Path(info["manifest"]["path"]).name != "manifest.json":
        raise PermissionError("Invalid local dataset manifest")
    return info


def inventory(node) -> dict:
    profiles = {}
    for folder in (local_root(node) / "profiles").glob("*/policy.json"):
        name = folder.parent.name
        info = policy(node, name)
        profiles[name] = ["verify", "analyze"] if "rule" in info else ["verify"]
    return dict(
        system=sys.platform if sys.platform in ("win32", "linux") else "other",
        cpus=os.cpu_count() or 1,
        profiles=profiles,
    )


def next_offer(client):
    info = inventory(client.node)
    profiles = info["profiles"]
    if len(profiles) > MAX_PROFILES:
        raise ValueError(f"Inventory exceeds {MAX_PROFILES} profiles")
    if len(profiles) <= 64:
        return client(dict(action="poll", inventory=info))
    items = sorted(profiles.items())
    batch = str(uuid4())
    for offset in range(0, len(items), PAGE_SIZE):
        chunk = dict(items[offset : offset + PAGE_SIZE])
        reply = client(
            dict(action="inventory_page", batch=batch, offset=offset, profiles=chunk)
        )
        if reply.get("state") != "staged" or reply.get("received") != offset + len(
            chunk
        ):
            raise RuntimeError("Inventory page not acknowledged")
    return client(
        dict(
            action="poll",
            inventory=dict(info, profiles={}),
            batch=batch,
            profiles_sha256=hashlib.sha256(encode(profiles)).hexdigest(),
        )
    )


def task_path(node, task_id):
    return plain_path(local_root(node) / "results" / identifier(task_id))


def evaluate(project, task, folder):
    node = task["node"]
    info = policy(node, task["profile"])
    if task["operation"] == "analyze" and "rule" not in info:
        raise PermissionError("Rule not approved locally")
    paths = {}
    for name, item in info.items():
        path = plain_path(Path(item["path"]))
        if pin(path) != item:
            raise PermissionError("Approved input changed")
        paths[name] = path
    dataset = paths["manifest"].parent
    limits = Workload(registry=data_root() / "workloads")
    with participation(limits.registry):
        limits.bind(folder)
        verified = verify_dataset(dataset)
        counts = {"issues": len(verified["issues"])}
        status = verified["status"]
        if status == "passed" and verified["dataset_status"] not in (
            "passed",
            "passed_with_warnings",
        ):
            status = "needs_verification"
        if status == "passed" and task["operation"] == "analyze":
            report = analyze_dump(
                project,
                dataset,
                folder / "analysis",
                rule=paths["rule"],
                mapping_path=paths.get("mapping"),
                columns=Columns(workload=limits),
                report_level="summary",
            )
            status = report["status"]
            if report["rules"]:
                counts = {
                    "match": 0,
                    "no_match": 0,
                    "insufficient_data": 0,
                    **report["rules"][0]["counts"],
                }
            if status == "passed" and (
                len(report["rules"]) != 1
                or report["rules"][0]["status"] != "passed"
                or sum(counts.values()) != verified["events"]
                or counts.get("insufficient_data")
            ):
                status = "needs_verification"
        if policy(node, task["profile"]) != info or any(
            pin(paths[name]) != item for name, item in info.items()
        ):
            raise PermissionError("Input changed during verification")
        return {
            "verification": verified,
            "status": status,
            "counts": counts,
            "resources": limits.summary(),
            "inputs": info,
        }


def check(project, node, task_id):
    folder = task_path(node, task_id)
    task = decode(plain_path(folder / "task.json").read_bytes())
    valid_task(task, node)
    if task["task_id"] != task_id:
        raise ValueError("Wrong task")
    try:
        detail = evaluate(project, task, folder)
    except (PermissionError, FileNotFoundError) as error:
        detail = {"status": "blocked", "reason": str(error), "counts": {}}
    except Exception as error:
        detail = {"status": "error", "reason": str(error), "counts": {}}
    save(folder / "detail.json", detail)
    return 0


def command(project, node, task_id):
    result = [sys.executable]
    if not getattr(sys, "frozen", False):
        result += ["-B", str(project / "main.py")]
    return result + ["fleet", "_check", node, task_id]


def heartbeat(client, envelope, deadline):
    from handlers.fleet_transport import transient

    for delay in (1, 2, 0):
        try:
            return client(dict(action="heartbeat", **envelope))["state"]
        except (OSError, HTTPException) as exc:
            if (
                not transient(exc)
                or not delay
                or time.monotonic() + delay + 8 >= deadline
            ):
                raise
            time.sleep(delay)


def execute(project, node, task, folder, client, timeout):
    envelope = dict(task_id=task["task_id"], attempt_id=task["attempt_id"])
    if heartbeat(client, envelope, time.monotonic() + min(timeout, 30)) != "accepted":
        return "cancelled"
    proc = None
    try:
        with (folder / "worker.log").open("xb") as log:
            proc = subprocess.Popen(
                command(project, node, task["task_id"]),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        deadline = time.monotonic() + timeout
        while proc.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "timeout"
            try:
                proc.wait(timeout=min(5, remaining))
            except subprocess.TimeoutExpired:
                if time.monotonic() >= deadline:
                    return "timeout"
                if heartbeat(client, envelope, deadline) != "accepted":
                    return "cancelled"
        if proc.returncode:
            return "error"
    finally:
        if proc is not None:
            finish_worker(proc, folder / "worker.log")
    return "finished"


def summary(task, detail):
    result: dict = dict(
        task_id=task["task_id"],
        attempt_id=task["attempt_id"],
        status=detail["status"],
        counts=detail["counts"],
        sha256=hashlib.sha256(encode(detail)).hexdigest(),
    )
    if detail["status"] == "passed":
        verified = detail["verification"]
        if (
            verified["status"] != "passed"
            or verified["issues"]
            or verified["dataset_status"] not in ("passed", "passed_with_warnings")
        ):
            raise ValueError("Incomplete dataset")
        proof = dict(
            operation=task["operation"],
            events=verified["events"],
            manifest_sha256=detail["inputs"]["manifest"]["sha256"],
        )
        if task["operation"] == "analyze":
            proof["rule_sha256"] = detail["inputs"]["rule"]["sha256"]
        result["proof"] = proof
    validate_summary(result, task["operation"])
    return result


def send_result(client, folder):
    payload = decode(plain_path(folder / "result.json").read_bytes())
    result = payload["result"]
    task = decode(plain_path(folder / "task.json").read_bytes())
    valid_task(task, client.node)
    validate_summary(result, task["operation"])
    source = plain_path(folder / "interrupted.json")
    if not source.exists():
        source = plain_path(folder / "termination.json")
    if not source.exists():
        source = plain_path(folder / "detail.json")
    if encode(summary(task, decode(source.read_bytes()))) != encode(result):
        raise PermissionError("Local evidence changed")
    if folder.name != result["task_id"]:
        raise PermissionError("Result directory does not match the task")
    if not hmac.compare_digest(tag(client.key, "result", result), payload["mac"]):
        raise PermissionError("Local summary changed")
    if (
        client(
            dict(
                action="result",
                task_id=result["task_id"],
                attempt_id=result["attempt_id"],
                result=result,
            )
        )["state"]
        != "recorded"
    ):
        raise RuntimeError("Result not acknowledged")
    plain_path(folder / "ack").touch(exist_ok=False)


def commit_result(folder, client, task, detail):
    result = summary(task, detail)
    save(folder / "result.json", dict(result=result, mac=tag(client.key, "result", result)))
    return result


def resume_delivery(root, client):
    """Called under the poll lock. Never start a second worker for a saved task."""
    for directory in plain_path(root / "results").glob("*"):
        if (directory / "ack").exists() or not directory.is_dir():
            continue
        folder = plain_path(directory)
        if not plain_path(folder / "result.json").exists():
            intent = plain_path(folder / "accepted.json")
            if not intent.exists():
                # Legacy folders have no authenticated admission record.
                continue
            task = decode(plain_path(folder / "task.json").read_bytes())
            valid_task(task, client.node)
            signature = decode(intent.read_bytes())["signature"]
            if folder.name != task["task_id"] or not hmac.compare_digest(
                tag(client.key, "task", task), signature
            ):
                raise PermissionError("Interrupted task authentication failed")
            # An unfinished worker may have left partial output. Never promote it.
            detail = dict(status="error", reason="Interrupted before result commit", counts={})
            save(folder / "interrupted.json", detail)
            commit_result(folder, client, task, detail)
            print(f"[{client.node}] Task {folder.name} interrupted. Retained local evidence.", file=sys.stderr)
        send_result(client, folder)
        if (folder / "interrupted.json").exists():
            return dict(state="interrupted", status="error", task_id=folder.name,
                        reason="Interrupted before result commit. No automatic rerun.")
    return None


def poll(project, client, timeout):
    node = client.node
    root = local_root(node)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with installation_lock(root / "poll"):
        recovered = resume_delivery(root, client)
        if recovered:
            return recovered
        offer = next_offer(client)
        if offer["state"] != "accepted":
            return {"state": offer["state"]}
        task = offer["task"]
        if not hmac.compare_digest(offer["signature"], tag(client.key, "task", task)):
            raise PermissionError("Invalid task authentication")
        admission = valid_task(task, node)
        folder = task_path(node, task["task_id"])
        folder.mkdir(mode=0o700, parents=True, exist_ok=False)
        save(folder / "task.json", task)
        save(folder / "accepted.json", {"signature": offer["signature"]})
        try:
            if not admission.accepts(datetime.now(timezone.utc)):
                state = "blocked"
            elif task["operation"] not in inventory(node)["profiles"].get(
                task["profile"], []
            ):
                state = "blocked"
            else:
                state = execute(project, node, task, folder, client, timeout)
        except ExchangeDenied:
            raise
        except (OSError, ValueError, RuntimeError, HTTPException) as error:
            state = "error"
            save(folder / "error.json", {"reason": str(error)})
        if state == "finished":
            detail = decode(plain_path(folder / "detail.json").read_bytes())
        else:
            detail = dict(
                status="error" if state == "timeout" else state, reason=state, counts={}
            )
            save(folder / "termination.json", detail)
        result = commit_result(folder, client, task, detail)
        send_result(client, folder)
        return result
