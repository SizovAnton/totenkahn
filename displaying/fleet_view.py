"""Presentation of already authorized fleet and campaign snapshots."""

from contextlib import contextmanager
import hashlib
import json
import sys
import time

from rich.console import Group
from rich.live import Live
from rich.table import Table
from rich.text import Text

from displaying.console import console_capabilities, create_console, is_terminal
from displaying.results import clean

PALETTE = (
    "cyan",
    "magenta",
    "bright_blue",
    "bright_cyan",
    "bright_magenta",
    "bright_white",
)


def literal(value):
    return clean(value).replace("\n", " ").replace("\t", " ")


def node_label(name):
    name = literal(name or "?")
    index = int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big")
    return Text(name, style="bold " + PALETTE[index % len(PALETTE)], overflow="fold")


def state(value):
    value = literal(value or "unknown")
    style = "yellow"
    if value in ("online", "valid", "passed", "verified", "met"):
        style = "bold green"
    elif value in (
        "offline",
        "expired",
        "revoked",
        "failed",
        "error",
        "not_met",
        "blocked",
        "not_yet_valid",
    ):
        style = "bold red"
    elif value in ("running", "accepted", "queued"):
        style = "cyan"
    return Text(value.upper().replace("_", " "), style=style)


def elapsed(seconds):
    if seconds is None:
        return "never"
    if seconds < 0:
        return "clock skew"
    for unit, period in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= period:
            return f"{int(seconds // period)}{unit}"
    return f"{int(seconds)}s"


def heading(title):
    if title.startswith("Executor / "):
        return Text.assemble(
            ("EXECUTOR  ", "bold"), node_label(title.split(" / ", 1)[1])
        )
    return Text(clean(title), style="bold cyan")


def announce(role, value, json_output):
    if json_output or not is_terminal(sys.stdout) or not is_terminal(sys.stderr):
        return
    line = Text(role + "  ", style="bold cyan")
    line.append_text(node_label(value) if role == "EXECUTOR" else Text(literal(value)))
    create_console(sys.stderr).print(line)


def grid(headers, rows, width):
    if not rows:
        return Text("No entries in scope.", style="dim")
    if width < 76:
        lines = []
        for row in rows:
            text = Text()
            for column, cell in zip(headers, row):
                if text:
                    text.append("  |  ", style="dim")
                text.append(column + " ", style="dim")
                text.append_text(cell)
            lines.append(text)
        return Group(*lines)
    table = Table(
        box=None, expand=True, padding=(0, 1), pad_edge=False, header_style="bold"
    )
    for title in headers:
        table.add_column(title, overflow="fold")
    for row in rows:
        table.add_row(*row)
    return table


def inventory_view(records, width):
    title = Text(
        f"CONTROLLER  /  Inventory    {sum(bool(r['online']) for r in records)}/{len(records)} online",
        style="bold",
    )
    rows = []
    for row in records:
        info = row.get("inventory") or {}
        cert = row["certificate"]
        validity = state(cert["validity"])
        if cert.get("seconds_remaining", 0) > 0:
            validity.append(" " + elapsed(cert["seconds_remaining"]))
        profiles = ", ".join(sorted(info.get("profiles", {}))) or "-"
        rows.append(
            (
                node_label(row["node"]),
                state(row["health"]),
                Text(elapsed(row["seconds_since_contact"])),
                validity,
                Text(literal(info.get("system", "-"))),
                Text(literal(profiles)),
            )
        )
    return Group(
        title,
        grid(
            ("Executor", "Health", "Last seen", "Certificate", "OS", "Profiles"),
            rows,
            width,
        ),
    )


def task_view(records, width):
    title = Text(f"CONTROLLER  /  Tasks    {len(records)} in scope", style="bold")
    rows = []
    for task in records:
        status = state(task["state"])
        if task["state"] == "passed" and task["operation"] == "analyze":
            counts = (task.get("result") or {}).get("counts", {})
            if "match" in counts and "no_match" in counts:
                status.append(
                    f"  MATCH {counts['match']} / NO MATCH {counts['no_match']}",
                    style="default",
                )
        rows.append(
            (
                node_label(task["node"]),
                status,
                Text(literal(task["operation"])),
                Text(literal(task["profile"])),
                Text(literal(task["task_id"])),
            )
        )
    return Group(
        title,
        grid(("Executor", "State", "Operation", "Profile", "Task ID"), rows, width),
    )


def step_note(step, spec, steps, phase):
    decision = step["decision"]
    if decision == "waiting":
        pending = [
            dep
            for dep in spec.get("after", [])
            if steps.get(dep, {}).get("decision") != "passed"
        ]
        if pending:
            return "Waiting for " + ", ".join(pending)
        return "Campaign paused" if phase == "paused" else "Awaiting dispatch"
    if decision == "queued":
        return "Campaign paused" if phase == "paused" else "Awaiting executor poll"
    if decision == "accepted":
        return "Awaiting result"
    if decision == "unknown":
        return "Unconfirmed outcome"
    if decision == "cancelling":
        return "Awaiting cancellation"
    if step.get("reason"):
        return step["reason"]
    return (step.get("observed") or "-").upper().replace("_", " ")


def campaign_view(result, width):
    steps, plan = result["steps"], result["plan"]
    phase = result["phase"]
    complete = sum(
        s["decision"]
        in (
            "passed",
            "failed",
            "error",
            "blocked",
            "expired",
            "skipped",
            "cancelled",
            "not_met",
        )
        for s in steps.values()
    )
    passed = sum(s["decision"] == "passed" for s in steps.values())
    title = Text.assemble(
        ("CONTROLLER  /  Campaign  ", "bold"), literal(result["campaign_id"])
    )
    progress = Text.assemble(
        state(phase),
        f"   {complete}/{len(steps)} resolved   {passed} passed   Gate ",
        state(result["gate_status"]),
    )
    rows = []
    for name, step in steps.items():
        spec = plan.get(name, {})
        deps = ", ".join(spec.get("after", [])) or "-"
        rows.append(
            (
                node_label(step.get("node")),
                Text(literal(name)),
                Text(literal(spec.get("operation", "-"))),
                state(step["decision"]),
                Text(literal(deps)),
                Text(literal(step_note(step, spec, steps, phase))),
            )
        )
    parts = [title, progress]
    if result.get("integrity") not in (None, "verified"):
        parts.append(
            Text(
                "Plan integrity unverified. Review the saved evidence.",
                style="bold yellow",
            )
        )
    if result.get("reason"):
        parts.append(Text(literal(result["reason"]), style="yellow"))
    return Group(
        *parts,
        grid(
            ("Executor", "Step", "Operation", "State", "After", "Outcome / delay"),
            rows,
            width,
        ),
    )


VIEWS = {
    "Fleet / inventory": inventory_view,
    "Fleet / status": task_view,
}


def snapshot(title, payload, width):
    if title == "Campaign validation":
        rows = []
        for name, check in payload["checks"].items():
            spec = payload["plan"][name]
            rows.append(
                (
                    node_label(check["node"]),
                    Text(literal(name)),
                    Text(literal(spec["profile"])),
                    Text(literal(spec["operation"])),
                    state(check["status"]),
                    Text(literal(check.get("reason") or "-")),
                )
            )
        return Group(
            Text.assemble(
                ("CONTROLLER  /  Campaign validation    ", "bold"),
                state(payload["status"]),
            ),
            Text(literal(payload["scope"])),
            grid(
                ("Executor", "Step", "Profile", "Operation", "State", "Reason"),
                rows,
                width,
            ),
            Text(f"Tasks created: {payload['tasks_created']}"),
        )
    if title == "Evidence campaign":
        if "steps" not in payload:
            return None
        return campaign_view(payload, width)
    if title in VIEWS:
        return VIEWS[title](payload[title.split(" / ")[1]], width)
    return None


@contextmanager
def monitor(title, json_output):
    """Stream fleet snapshots as JSON lines. Campaign watch emits its final JSON only."""
    if json_output or not is_terminal(sys.stdout):

        def machine(payload):
            if title != "Evidence campaign":
                print(
                    json.dumps(payload, ensure_ascii=False, allow_nan=False), flush=True
                )

        yield machine
        return
    console = create_console()
    hint = Text("Refresh 2s  |  Ctrl+C stops monitoring only", style="dim")

    def frame(payload):
        # Bring active work to the top when the live viewport cannot fit all rows.
        if title == "Fleet / status":
            payload = {
                "status": sorted(
                    payload["status"],
                    key=lambda row: row["state"]
                    not in ("queued", "accepted", "cancelling"),
                )
            }
        elif title == "Evidence campaign":
            steps = sorted(
                payload["steps"].items(),
                key=lambda item: item[1]["decision"] == "passed",
            )
            payload = dict(payload, steps=dict(steps))
        view = snapshot(title, payload, console.width)
        if view is None:
            raise ValueError("Unexpected monitoring snapshot")
        return view

    if console_capabilities(sys.stdout)["rendering"] == "ansi":
        with Live(
            console=console,
            auto_refresh=False,
            transient=True,
            redirect_stdout=False,
            redirect_stderr=False,
        ) as live:

            def refresh(payload):
                live.update(Group(hint, frame(payload)), refresh=True)

            yield refresh
    else:
        console.print(hint)
        previous = None

        def plain(payload):
            nonlocal previous
            # Do not flood non-VT consoles with identical health snapshots.
            key = payload
            if title == "Fleet / inventory":
                key = [
                    {
                        k: v
                        for k, v in row.items()
                        if k
                        not in ("seconds_since_contact", "last_seen", "certificate")
                    }
                    | {"validity": row["certificate"]["validity"]}
                    for row in payload["inventory"]
                ]
            if key != previous:
                console.print(Text(time.strftime("%H:%M:%S"), style="dim"))
                console.print(frame(payload))
                previous = key

        yield plain
