"""Transactional orchestration of local evidence checks on registered lab nodes."""

import json
import hmac
from pathlib import Path
import time
from contextlib import nullcontext
from uuid import uuid4

from handlers.access import current, principal
from handlers.fleet import Fleet, identifier, token, OPERATIONS, confirmed, tag
from handlers.fleet_transport import decode
from handlers.workload import seconds
from handlers.cli_help import HelpfulParser
from handlers.cli_result import emit_result
from handlers.runtime_paths import data_root

PENDING = {"waiting", "queued", "accepted", "cancelling"}
OPEN = {"running", "paused", "cancelling"}


def initialize(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS campaign_seals(cid TEXT,node TEXT,mac TEXT NOT NULL,PRIMARY KEY(cid,node))"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS campaign_reruns(cid TEXT PRIMARY KEY, parent TEXT NOT NULL)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS campaigns(id TEXT PRIMARY KEY,phase TEXT,plan TEXT)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS campaign_steps(cid TEXT,name TEXT,task TEXT UNIQUE,outcome TEXT,PRIMARY KEY(cid,name))"
    )


def validate(plan):
    if (
        not isinstance(plan, dict)
        or set(plan) != {"steps"}
        or not isinstance(plan["steps"], list)
        or not 1 <= len(plan["steps"]) <= 256
    ):
        raise ValueError("Supply 1 to 256 named checks")
    steps = {}
    for item in plan["steps"]:
        if (
            not isinstance(item, dict)
            or set(item)
            - {"id", "node", "profile", "operation", "after", "ttl", "expect"}
            or not {"id", "node", "profile", "operation"} <= set(item)
        ):
            raise ValueError("Each step requires id, node, profile and operation")
        name = token(item["id"])
        deps = item.get("after", [])
        if (
            name in steps
            or item["operation"] not in OPERATIONS
            or not isinstance(deps, list)
            or any(not isinstance(d, str) for d in deps)
            or len(set(deps)) != len(deps)
        ):
            raise ValueError("Invalid step, operation or dependencies")
        steps[name] = dict(
            node=token(item["node"]),
            profile=token(item["profile"]),
            operation=item["operation"],
            after=deps,
            ttl=seconds(item.get("ttl", "30m")),
        )
        if "expect" in item:
            if item["operation"] != "analyze" or item["expect"] not in (
                "match",
                "no_match",
            ):
                raise ValueError(
                    "Only analyze supports expect, either match or no_match"
                )
            steps[name]["expect"] = item["expect"]
    ordered = {}
    while len(ordered) < len(steps):
        ready = {
            k: v
            for k, v in steps.items()
            if k not in ordered and set(v["after"]) <= ordered.keys()
        }
        if not ready:
            raise ValueError("Missing or cyclic dependency")
        ordered.update(ready)
    return ordered


def preflight(store, plan):
    steps = validate(plan)
    checks = {}
    with store.transaction() as db:
        inventory = {r["node"]: r for r in store.inventory(db)}
        for name, spec in steps.items():
            node = spec["node"]
            info = inventory.get(node)
            store.credentials(db, node)
            if not info or info["health"] in ("expired", "not_yet_valid"):
                raise ValueError(f"{node} has no valid registration")
            reason = None
            if not info["online"] or not info["inventory"]:
                reason = "No recent executor inventory"
            elif spec["operation"] not in info["inventory"]["profiles"].get(
                spec["profile"], []
            ):
                reason = "Operation unavailable in last reported profile"
            elif info["certificate"]["validity"] == "unknown":
                reason = "Certificate dates unknown"
            checks[name] = dict(
                node=node,
                status="needs_verification" if reason else "passed",
                reason=reason,
            )
    return dict(
        status=(
            "needs_verification"
            if any(c["reason"] for c in checks.values())
            else "passed"
        ),
        plan=steps,
        checks=checks,
        tasks_created=0,
        scope="Controller registration and last reported capabilities only",
    )


def create(store, plan):
    with store.transaction() as db:
        return start_run(store, db, validate(plan))


def plan_proofs(store, db, cid, raw, records):
    parent = db.execute(
        "SELECT parent FROM campaign_reruns WHERE cid=?", (cid,)
    ).fetchone()
    plan = json.loads(raw)
    if not isinstance(plan, dict) or not plan or plan.keys() != records.keys():
        raise ValueError("Invalid campaign steps")
    payload = dict(
        campaign=cid,
        parent=parent[0] if parent else None,
        plan=raw,
        tasks={name: r["task"] for name, r in records.items()},
    )
    return {
        node: tag(store.credentials(db, node), "campaign-v1", payload)
        for node in {spec["node"] for spec in plan.values()}
    }


def seal(store, db, cid, raw):
    proofs = plan_proofs(store, db, cid, raw, rows(db, cid))
    db.executemany(
        "INSERT OR REPLACE INTO campaign_seals VALUES (?,?,?)",
        [(cid, node, mac) for node, mac in proofs.items()],
    )


def verified_plan(store, db, cid, raw, records):
    try:
        stored = dict(
            db.execute("SELECT node,mac FROM campaign_seals WHERE cid=?", (cid,))
        )
        expected = plan_proofs(store, db, cid, raw, records)
        if stored.keys() == expected.keys() and all(
            hmac.compare_digest(stored[n], mac) for n, mac in expected.items()
        ):
            return json.loads(raw)
    except (ValueError, TypeError, KeyError, OSError, RecursionError):
        pass
    return {}


def rerun(store, parent, *, rights=None):
    with store.transaction() as db:
        if rights is not None and not visible(store, db, parent, rights):
            raise PermissionError("Campaign outside authorized groups or unverifiable")
        row = db.execute(
            "SELECT phase,plan FROM campaigns WHERE id=?", (identifier(parent),)
        ).fetchone()
        if not row or row["phase"] in OPEN:
            raise ValueError("Rerun requires a finished campaign")
        original = verified_plan(store, db, parent, row["plan"], rows(db, parent))
        if not original:
            raise ValueError(
                "Campaign integrity unverified. Review and start a fresh plan."
            )
        plan = {"steps": [dict(spec, id=name) for name, spec in original.items()]}
        return start_run(store, db, validate(plan), parent)


def start_run(store, db, steps, parent=None):
    cid = str(uuid4())
    if parent:
        db.execute("INSERT INTO campaign_reruns VALUES (?,?)", (cid, parent))
    for node in {v["node"] for v in steps.values()}:
        store.credentials(db, node)
    db.execute("INSERT INTO campaigns VALUES (?,'running',?)", (cid, json.dumps(steps)))
    db.executemany(
        "INSERT INTO campaign_steps VALUES (?,?,NULL,NULL)",
        [(cid, k) for k in steps],
    )
    seal(store, db, cid, json.dumps(steps))
    store.audit(db, principal(), "start", cid)
    advance(store, db, cid)
    return cid


def rows(db, cid):
    return {
        r["name"]: dict(r)
        for r in db.execute(
            """SELECT s.*,t.state,t.result,t.updated,t.body,t.node,t.mac,r.mac AS receipt FROM campaign_steps s
    LEFT JOIN tasks t ON s.task=t.id LEFT JOIN receipts r ON s.task=r.task WHERE s.cid=?""",
            (cid,),
        )
    }


def phase_change(store, db, cid, value, actor="controller"):
    db.execute("UPDATE campaigns SET phase=? WHERE id=?", (value, cid))
    store.audit(db, actor, value, cid)


def evaluate(store, db, row, spec):
    state = row["outcome"] or row["state"] or "waiting"
    expected = spec.get("expect")
    observed = None
    expectation = "needs_verification" if expected else "not_evaluated"
    reason = None
    if state in ("passed", "not_met"):
        if not confirmed(store, db, row, spec):
            state = "needs_verification"
            reason = "Missing or invalid completion proof"
        elif spec["operation"] == "analyze":
            counts = json.loads(row["result"])["counts"]
            observed = "match" if counts["match"] else "no_match"
            if expected:
                if expected != observed:
                    state = "not_met"
                    expectation = "not_met"
                    reason = f"Expected {expected}, observed {observed}"
                elif state == "passed":
                    expectation = "met"
    if state != "passed" and not reason:
        reason = (
            "Prerequisite did not pass" if state == "skipped" else f"Processing {state}"
        )
    return dict(
        decision=state,
        processing=row["state"] or "not_started",
        expect=expected,
        observed=observed,
        expectation=expectation,
        reason=reason,
    )


def summarize(steps):
    decisions = {s["decision"] for s in steps}
    expectations = {s["expectation"] for s in steps}
    detection = next(
        (v for v in ("not_met", "needs_verification", "met") if v in expectations),
        "not_evaluated",
    )
    gate = "needs_verification"
    if decisions == {"passed"}:
        gate = "passed"
    elif decisions & {"failed", "not_met", "error", "blocked", "cancelled", "expired"}:
        gate = "failed"
    return dict(gate_status=gate, detection_expectation=detection)


def advance(store, db, cid):
    phase, raw = db.execute(
        "SELECT phase,plan FROM campaigns WHERE id=?", (cid,)
    ).fetchone()
    if phase not in OPEN:
        return
    records = rows(db, cid)
    states = {}
    plan = verified_plan(store, db, cid, raw, records)
    assigned = False
    if not plan:
        phase_change(store, db, cid, "incomplete")
        return
    for name, spec in plan.items():
        row = records[name]
        state = evaluate(store, db, row, spec)["decision"]
        parents = [states[k] for k in spec["after"]]
        if state == "queued" and any(p != "passed" for p in parents):
            store.transition(db, "controller", row["task"], "cancelled")
            state = "skipped"
        if phase == "cancelling":
            if state == "waiting":
                state = "cancelled"
            elif state in ("queued", "accepted"):
                state = "cancelled" if state == "queued" else "cancelling"
                store.transition(db, "controller", row["task"], state)
        elif state == "waiting" and phase == "running":
            if any(p not in PENDING and p != "passed" for p in parents):
                state = "skipped"
            elif all(p == "passed" for p in parents):
                try:
                    task = store.enqueue(
                        db,
                        [spec["node"]],
                        spec["operation"],
                        spec["profile"],
                        spec["ttl"],
                        campaign=[cid, name],
                    )[0]
                except (OSError, ValueError):
                    state = "blocked"
                else:
                    db.execute(
                        "UPDATE campaign_steps SET task=? WHERE cid=? AND name=?",
                        (task["task_id"], cid, name),
                    )
                    assigned = True
                    state = "queued"
        if state not in PENDING and row["outcome"] != state:
            db.execute(
                "UPDATE campaign_steps SET outcome=? WHERE cid=? AND name=?",
                (state, cid, name),
            )
            store.audit(db, "controller", name + "=" + state, cid)
        states[name] = state
    if assigned:
        seal(store, db, cid, raw)
    if not PENDING.intersection(states.values()):
        outcomes = set(states.values())
        final = (
            "passed"
            if outcomes == {"passed"}
            else "partial" if "passed" in outcomes else "failed"
        )
        if "unknown" in outcomes:
            final = "incomplete"
        elif phase == "cancelling":
            final = "cancelled"
        phase_change(store, db, cid, final)


def advance_all(store, db):
    for row in db.execute(
        "SELECT id FROM campaigns WHERE phase IN ('running','cancelling')"
    ).fetchall():
        advance(store, db, row[0])


def inspect_campaign(store, cid, action="status", *, rights=None) -> dict:
    with store.transaction() as db:
        if rights is not None and not visible(store, db, cid, rights):
            raise PermissionError("Campaign outside authorized groups or unverifiable")
        if action != "ci":
            store.expire(db)
        row = db.execute(
            "SELECT * FROM campaigns WHERE id=?", (identifier(cid),)
        ).fetchone()
        if not row:
            raise ValueError("Unknown campaign")
        if action != "ci":
            advance(store, db, cid)
        if action in ("pause", "resume", "cancel"):
            phase = db.execute(
                "SELECT phase FROM campaigns WHERE id=?", (cid,)
            ).fetchone()[0]
            allowed = {
                "pause": {"running"},
                "resume": {"paused"},
                "cancel": {"paused", "running"},
            }
            if phase not in allowed[action]:
                raise ValueError("Invalid transition from " + phase)
            phase_change(
                store,
                db,
                cid,
                {"pause": "paused", "resume": "running", "cancel": "cancelling"}[
                    action
                ],
                principal(),
            )
            advance(store, db, cid)
        phase = db.execute("SELECT phase FROM campaigns WHERE id=?", (cid,)).fetchone()[
            0
        ]
        steps = {}
        records = rows(db, cid)
        plan = verified_plan(store, db, cid, row["plan"], records)
        if not plan:
            phase = "incomplete"
        for name, r in records.items():
            try:
                result = json.loads(r["result"] or "null")
            except (TypeError, ValueError, RecursionError):
                result = None
            spec = plan.get(name, {})
            steps[name] = dict(
                task=r["task"],
                node=spec.get("node"),
                **(
                    evaluate(store, db, r, spec)
                    if plan
                    else dict(
                        decision="needs_verification",
                        processing=r["state"],
                        expect=None,
                        observed=None,
                        expectation="needs_verification",
                        reason="Unverified plan or task binding. Review and start a fresh plan.",
                    )
                ),
                latest_state=(
                    result.get("status", r["state"])
                    if isinstance(result, dict)
                    else r["state"]
                ),
                result=result,
            )
        if phase == "passed" and (
            not steps
            or steps.keys() != plan.keys()
            or any(step["decision"] != "passed" for step in steps.values())
        ):
            phase = "incomplete"
        timeline = [
            dict(r)
            for r in db.execute(
                """SELECT a.at,a.actor,a.action,s.name AS step FROM audit a
        LEFT JOIN campaign_steps s ON a.subject=s.task WHERE a.subject=? OR s.cid=? ORDER BY a.rowid""",
                (cid, cid),
            )
        ]
        link = db.execute(
            "SELECT parent FROM campaign_reruns WHERE cid=?", (cid,)
        ).fetchone()
        hosts = {}
        for name, step in steps.items():
            hosts.setdefault(step["node"], {"steps": []})["steps"].append(name)
        for host in hosts.values():
            host.update(summarize([steps[name] for name in host["steps"]]))
        summary = summarize(steps.values())
        if (
            not plan
            or phase in OPEN
            or steps.keys() != plan.keys()
            or (phase != "passed" and summary["gate_status"] == "passed")
        ):
            summary["gate_status"] = "needs_verification"
        return dict(
            campaign_id=cid,
            integrity="verified" if plan else "needs_verification",
            previous_id=link[0] if link else None,
            phase=phase,
            plan=plan,
            **summary,
            gate_scope="Confirmed processing and explicit analysis expectations",
            hosts=hosts,
            steps=steps,
            timeline=timeline,
        )


def visible(store, db, cid, rights):
    if rights.role == "administrator":
        return True
    row = db.execute("SELECT plan FROM campaigns WHERE id=?", (identifier(cid),)).fetchone()
    if not row:
        return False
    plan = verified_plan(store, db, cid, row["plan"], rows(db, cid))
    return bool(plan) and rights.includes(spec["node"] for spec in plan.values())


def dispatch(argv):
    cli = HelpfulParser(
        prog="totenkahn campaign",
        description='Validate PLAN.json without scheduling, then start PLAN.json. Use status, pause, resume, cancel, watch or rerun UUID. Watch reads controller snapshots every 2s. Ctrl+C leaves the campaign running. --json emits only the final report. Rerun creates a new campaign from a finished plan. Pause holds dispatch while active checks finish and queued TTL continues. Use report UUID --output NEW.json, verify UUID or wait UUID --timeout 30m. Gate exits 0 passed, 1 failed, 2 error, 3 pending or uncertain. Only confirmed steps meeting optional expectations unlock after dependencies. For analyze, match requires at least one match and no_match requires zero, both with complete coverage. Example: {"steps":[{"id":"check","node":"alpha","operation":"analyze","profile":"local","expect":"no_match","ttl":"1h","after":[]}]}',
    )
    cli.add_argument(
        "action",
        choices=(
            "validate",
            "rerun",
            "start",
            "list",
            "status",
            "pause",
            "resume",
            "cancel",
            "report",
            "watch",
            "verify",
            "wait",
        ),
    )
    cli.add_argument("target", nargs="?")
    cli.add_argument("--output", type=Path)
    cli.add_argument(
        "--timeout",
        type=seconds,
        help="Wait only. Default 5m. Expiry leaves the campaign running.",
    )
    cli.add_argument("--json", action="store_true")
    args = cli.parse_args(argv)
    rights = current()
    rights.campaign(args.action)
    snapshot = rights.role != "administrator"
    if args.timeout is not None and args.action != "wait":
        cli.error("--timeout requires wait UUID")
    if bool(args.target) != (args.action != "list") or bool(args.output) != (
        args.action == "report"
    ):
        cli.error(
            "Use list, validate PLAN.json, start PLAN.json, rerun UUID, ACTION UUID or report UUID --output NEW.json"
        )
    store = Fleet(
        data_root() / "controller",
        readonly=args.action == "watch" or (
            snapshot and args.action not in ("start", "rerun", "pause", "resume", "cancel")
        ),
    )
    if args.action == "list":
        with store.transaction() as db:
            if not snapshot:
                store.expire(db)
                advance_all(store, db)
            campaigns = [
                dict(r)
                for r in db.execute(
                    "SELECT id,phase FROM campaigns ORDER BY rowid DESC"
                )
                if visible(store, db, r["id"], rights)
            ]
        for item in campaigns:
            if item["phase"] == "passed":
                item["phase"] = inspect_campaign(store, item["id"], "ci", rights=rights)["phase"]
        result = {"campaigns": campaigns}
    else:
        cid = args.target
        if args.action in ("validate", "start"):
            with Path(cid).open("rb") as stream:
                raw = stream.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError("Campaign plan exceeds 1 MiB")
            plan = decode(raw)
            rights.targets(spec["node"] for spec in validate(plan).values())
            if args.action == "validate":
                result = preflight(store, plan)
                emit_result(result, "Campaign validation", json_output=args.json)
                return 0 if result["status"] == "passed" else 3
            cid = create(store, plan)
        elif args.action == "rerun":
            cid = rerun(store, cid, rights=rights)
        deadline = (
            time.monotonic() + (args.timeout or 300) if args.action == "wait" else None
        )
        from displaying.fleet_view import monitor

        watching = args.action == "watch"
        try:
            with (monitor("Evidence campaign", args.json) if watching else nullcontext()) as refresh:
                while True:
                    if args.action in ("watch", "wait"):
                        rights = current()
                        rights.campaign(args.action)
                        snapshot = rights.role != "administrator"
                    read = watching or (snapshot and args.action not in ("pause", "resume", "cancel"))
                    result = inspect_campaign(store, cid, "ci" if read else args.action, rights=rights)
                    if result["phase"] not in OPEN:
                        break
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            result.update(
                                timed_out=True,
                                reason="Wait expired. Campaign was not cancelled.",
                            )
                            break
                        time.sleep(min(2, remaining))
                        continue
                    if args.action != "watch":
                        break
                    if refresh:
                        refresh(result)
                    time.sleep(2)
        except KeyboardInterrupt:
            if watching:
                return 130
            raise
        if args.action in ("verify", "wait", "report", "watch"):
            result["status"] = result["gate_status"]
        if args.output:
            with args.output.open("x", encoding="utf-8") as file:
                json.dump(result, file, indent=2)
    emit_result(result, "Evidence campaign", json_output=args.json)
    if args.action in ("verify", "wait", "report", "watch"):
        return {"passed": 0, "failed": 1, "needs_verification": 3}[
            str(result["gate_status"])
        ]
    return 0 if result.get("phase", "passed") in OPEN | {"passed"} else 3
