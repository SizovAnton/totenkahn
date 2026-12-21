"""Combine independently sealed intervals without inferring activity in gaps."""

from datetime import datetime
import hashlib
import json
from uuid import UUID

from handlers.installation import plain_path
from handlers.file_handlers import load_manual_test_context
from reporting.report import evaluate_manual_expectation

DECISIONS = ("match", "no_match", "insufficient_data", "not_applicable")


def stamp(value):
    instant = datetime.fromisoformat(value)
    if instant.tzinfo is None:
        raise ValueError("Missing UTC offset")
    return instant


def digest(path):
    path = plain_path(path)
    if not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("Missing or linked evidence file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(plain_path(path).read_text(encoding="utf-8"))


def segment_record(session, folder, report, reason, count):
    folder, report = plain_path(folder), plain_path(report)
    if (
        folder.parent != session.folder / "segments"
        or str(UUID(folder.name)) != folder.name
        or report.parent != session.folder / "reports"
        or report.suffix != ".json"
        or str(UUID(report.stem)) != report.stem
        or reason not in ("stop", "duration", "paused", "rotate")
    ):
        raise ValueError("Unexpected segment identity or stop reason")
    files = {
        name: digest(folder / name)
        for name in ("session.json", "scenario.json", "events.json", "checkpoint.jsonl")
    }
    files["report"] = digest(report)
    metadata = read(folder / "session.json")
    scenario = read(folder / "scenario.json")
    collection = metadata["collection"]
    channels = collection["ready_channels"]
    start, end = collection["ready_received_at"], collection["finished_at"]
    seconds = (stamp(end) - stamp(start)).total_seconds()
    if (
        metadata["session_id"] != folder.name
        or metadata["mode"] != "manual"
        or scenario["session_id"] != folder.name
        or scenario["status"] != "succeeded"
        or scenario["stop_reason"] != reason
        or collection["stop_reason"] != reason
        or collection["status"] != "completed"
        or collection["errors"]
        or not isinstance(channels, list)
        or not channels
        or channels != collection["requested_channels"]
        or channels != scenario["channels"]
        or seconds < 0
    ):
        raise ValueError("Unconfirmed collector interval")

    events = read(folder / "events.json")
    if type(count) is not int or not isinstance(events, list) or len(events) != count:
        raise ValueError("Inconsistent event count")
    with (folder / "checkpoint.jsonl").open(encoding="utf-8") as lines:
        for event, line in zip(events, lines, strict=True):
            item = json.loads(line)
            if (
                item["type"] != "event"
                or item["xml"] != event["raw_xml"]
                or event["channel"] not in channels
            ):
                raise ValueError("Checkpoint does not match the collected events")
    del events
    data = read(report)
    decisions = data["Decision Summary"]
    totals = data["Events Summary"]
    if (
        data["Observation ID"] != session.id
        or data["Report ID"] != report.stem
        or data["Session"]["Session ID"] != folder.name
        or data["Rule Snapshot"]["sha256"] != session.snapshot()["rule.yaml"]
        or data["Session Snapshot"] != metadata
        or totals["Total Events"] != count
        or totals["Match"] != decisions["match"]
        or totals["Unmatch"] != decisions["no_match"]
        or totals["Skipped"]
        != decisions["insufficient_data"] + decisions["not_applicable"]
        or set(decisions) != set(DECISIONS)
        or any(type(n) is not int or n < 0 for n in decisions.values())
        or sum(decisions.values()) != count
    ):
        raise ValueError("Segment report does not match the session")
    return dict(
        segment_id=folder.name,
        report_id=report.stem,
        started_at=start,
        finished_at=end,
        seconds=seconds,
        channels=channels,
        decisions=decisions,
        hashes=files,
    )


def checkpoints(session, confirmed):
    partial = []
    for folder in sorted(plain_path(session.folder / "segments").glob("*")):
        if folder.name in confirmed:
            continue
        path = plain_path(folder / "checkpoint.jsonl")
        rows = 0
        damaged = False
        if path.is_file():
            with path.open("rb") as lines:
                for line in lines:
                    try:
                        item = json.loads(line)
                        if (
                            not line.endswith(b"\n")
                            or item["type"] != "event"
                            or not isinstance(item["xml"], str)
                        ):
                            raise ValueError("Invalid checkpoint")
                        rows += 1
                    except (ValueError, TypeError, KeyError, RecursionError):
                        damaged = True
                        break
        partial.append(
            dict(
                segment=folder.name,
                checkpoint_records=rows,
                damaged=damaged,
                checkpoint_present=path.is_file(),
            )
        )
    return partial


def combined(session) -> dict:
    state = session.status()
    history = state["history"]
    issues = []
    gaps = []
    segments = []
    ids = set()
    counts = dict.fromkeys(DECISIONS, 0)
    context = None
    rule = ""
    try:
        session.verify_inputs()
        rule = session.snapshot()["rule.yaml"]
        if (session.folder / "context.json").exists():
            context = load_manual_test_context(session.folder / "context.json")
            context["expectation"]["rule_sha256"] = rule
    except (OSError, ValueError, KeyError, TypeError) as exc:
        issues.append(str(exc))
    for item in history:
        if item["action"] in (
            "error",
            "recovery",
            "heartbeat_gap",
            "interrupted",
            "clock_change",
        ):
            gaps.append(item)
        if item["action"] != "segment":
            continue
        try:
            seal = item["seal"]
            sid = seal["segment_id"]
            if (
                str(UUID(sid)) != sid
                or str(UUID(seal["report_id"])) != seal["report_id"]
            ):
                raise ValueError("Invalid stored identifier")
            if sid in ids:
                raise ValueError("Duplicate segment")
            folder = session.folder / "segments" / sid
            report = session.folder / "reports" / (seal["report_id"] + ".json")
            actual = segment_record(
                session, folder, report, item["reason"], item["events"]
            )
            if actual != seal:
                raise ValueError("Segment changed since completion")
            if segments:
                last = segments[-1]
                delta = (
                    stamp(actual["started_at"]) - stamp(last["finished_at"])
                ).total_seconds()
                if delta < 0 or actual["channels"] != last["channels"]:
                    raise ValueError("Overlapping intervals or changed channel scope")
                gaps.append(
                    dict(
                        action=last["reason"],
                        start=last["finished_at"],
                        end=actual["started_at"],
                        seconds=delta,
                    )
                )
            ids.add(sid)
            segments.append(
                dict(
                    **actual,
                    reason=item["reason"],
                    report=str(report),
                    events=item["events"],
                )
            )
            for key in counts:
                counts[key] += actual["decisions"][key]
        except (
            ValueError,
            TypeError,
            KeyError,
            OSError,
            AttributeError,
            RecursionError,
        ) as exc:
            issues.append(f"Segment at {item['at']}: {exc}")
    partial = checkpoints(session, ids)
    pauses = [item["at"] for item in history if item["action"] == "paused"]
    if (
        pauses
        and not any(g["action"] == "paused" for g in gaps)
        and (not segments or segments[-1]["reason"] != "paused")
    ):
        gaps.append(dict(action="paused", start=pauses[0], end=None))
    if state["phase"] == "heartbeat_overdue":
        gaps.append(
            dict(action="heartbeat_overdue", start=state["updated_at"], end=None)
        )

    if segments and segments[-1]["reason"] in ("paused", "rotate"):
        last = segments[-1]
        gaps.append(
            dict(
                action=last["reason"],
                start=last["finished_at"],
                end=state["updated_at"] if state["phase"] == "completed" else None,
            )
        )
    complete = bool(
        segments
        and state["phase"] == "completed"
        and not (issues or gaps or partial)
        and state["events"] == sum(counts.values())
    )
    observed = counts["match"] > 0
    known = complete and (
        observed or (counts["no_match"] > 0 and not counts["insufficient_data"])
    )
    decision = "match" if observed else "no_match" if known else "insufficient_data"
    expectation = evaluate_manual_expectation(
        context,
        {"Match": counts["match"], "Unmatch": counts["no_match"]},
        rule_sha256=rule,
        collection_status="completed" if known else "incomplete",
    )
    if issues:
        decision = "insufficient_data"
        expectation = dict(
            status="insufficient_data",
            reason="Evidence integrity could not be established",
        )
    status = (
        "error"
        if issues
        else (
            "needs_verification"
            if not known or expectation["status"] == "insufficient_data"
            else "failed" if expectation["status"] == "not_met" else "passed"
        )
    )
    return dict(
        schema_version=1,
        session_id=session.id,
        phase=state["phase"],
        status=status,
        scope="Recorded manual intervals only. Unconfirmed checkpoints are excluded from rule decisions.",
        coverage="complete" if complete else "incomplete",
        decision=decision,
        confirmed_events=sum(counts.values()),
        observed_seconds=sum(s["seconds"] for s in segments),
        remaining_seconds=state["remaining_seconds"],
        requested_seconds=history[0].get("duration_seconds") if history else None,
        pause_count=len(pauses),
        recovery_count=sum(item["action"] == "recovery" for item in history),
        decisions=counts,
        expectation=expectation,
        gaps=gaps,
        segments=segments,
        partial_segments=partial,
        issues=issues,
    )
