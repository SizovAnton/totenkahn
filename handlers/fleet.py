"""Transactional dispatch of named evidence checks. No executable payloads."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import os
import stat
import json
from pathlib import Path
import re
import sqlite3
import time
from uuid import uuid4, UUID

from handlers.access import principal
from handlers.evidence import canonical
from handlers.installation import plain_path
from handlers.workload import AdmissionWindow
from handlers.fleet_certificates import DEFAULT_WARNING, validity

LEASE = 45
PAGE_SIZE = 128
MAX_PROFILES = 8192
OPERATIONS = ("verify", "analyze")
FINAL = ("passed", "needs_verification", "failed", "cancelled", "error", "blocked")
ACTIVE = ("accepted", "cancelling")


def token(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch("[a-z][a-z0-9_-]{0,47}", value)
        or re.fullmatch(r"con|aux|nul|prn|com[0-9]|lpt[0-9]", value)
    ):

        raise ValueError(
            "Use lowercase IDs beginning with a letter, up to 48 characters"
        )
    return value


def identifier(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("Invalid task identifier")
    return value


def encode(value):
    return canonical(value).encode("utf-8")


def private_key_file(path):
    path = plain_path(Path(path))
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or (os.name == "posix" and info.st_mode & 0o077)
    ):
        raise PermissionError(
            "Private key requires a regular single-link file with owner-only access on POSIX"
        )
    return path, info


def secret(path):
    path, info = private_key_file(path)
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or opened.st_nlink != 1:
            raise PermissionError("Pairing key file changed")
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("Expected a unique 32-byte pairing key")
    return key


def tag(key, kind, value):
    return hmac.digest(key, kind.encode() + b"\x00" + encode(value), "sha256").hex()


def valid_task(task, node):
    fields = {
        "node",
        "operation",
        "profile",
        "task_id",
        "run_id",
        "attempt_id",
        "issued",
        "ttl",
    }
    if (
        not isinstance(task, dict)
        or set(task) != fields
        or task["node"] != node
        or task["operation"] not in OPERATIONS
    ):
        raise ValueError("Unexpected task envelope")
    token(task["node"])
    token(task["profile"])
    for name in ("task_id", "run_id", "attempt_id"):
        identifier(task[name])
    return AdmissionWindow(datetime.fromisoformat(task["issued"]), task["ttl"])


def valid_digest(value):
    return (
        isinstance(value, str)
        and value != "0" * 64
        and bool(re.fullmatch("[0-9a-f]{64}", value))
    )


def validate_summary(result, operation=None):
    if (
        not isinstance(result, dict)
        or set(result) - {"proof"}
        != {"task_id", "attempt_id", "status", "counts", "sha256"}
        or result["status"] not in FINAL
    ):
        raise ValueError("Invalid evidence summary")
    identifier(result["task_id"])
    identifier(result["attempt_id"])
    counts = result["counts"]
    if (
        not isinstance(counts, dict)
        or set(counts) - {"match", "no_match", "insufficient_data", "issues"}
        or any(type(n) is not int or n < 0 or n > 2**63 - 1 for n in counts.values())
    ):
        raise ValueError("Invalid counts")
    if not valid_digest(result["sha256"]):
        raise ValueError("Invalid evidence hash")
    if result["status"] != "passed":
        if "proof" in result:
            raise ValueError("Unexpected completion proof")
        return

    proof = result.get("proof")
    if not isinstance(proof, dict) or proof.get("operation") not in OPERATIONS:
        raise ValueError("Missing completion proof")
    if operation is not None and proof["operation"] != operation:
        raise ValueError("Operation mismatch")
    events = proof.get("events")
    fields = {"operation", "events", "manifest_sha256"}
    if proof["operation"] == "analyze":
        fields.add("rule_sha256")
        if not valid_digest(proof.get("rule_sha256")):
            raise ValueError("Missing rule digest")
        if (
            set(counts) != {"match", "no_match", "insufficient_data"}
            or counts["insufficient_data"]
            or sum(counts.values()) != events
        ):
            raise ValueError("Incomplete analysis coverage")
    elif counts != {"issues": 0}:
        raise ValueError("Incomplete verification")
    if (
        set(proof) != fields
        or type(events) is not int
        or not 1 <= events <= 2**63 - 1
        or not valid_digest(proof["manifest_sha256"])
    ):
        raise ValueError("Invalid completion proof")


def confirmed(store, db, row, spec):
    try:
        task = json.loads(row["body"])
        result = json.loads(row["result"])
        valid_task(task, row["node"])
        validate_summary(result, task["operation"])
        key = store.credentials(db, task["node"])
        return (
            row["state"] == result["status"] == "passed"
            and task["task_id"] == result["task_id"] == row["task"]
            and task["attempt_id"] == result["attempt_id"]
            and all(task[k] == spec[k] for k in ("node", "profile", "operation", "ttl"))
            and hmac.compare_digest(row["mac"], tag(key, "task", task))
            and hmac.compare_digest(row["receipt"], tag(key, "receipt", result))
        )
    except (ValueError, TypeError, KeyError, OSError, AttributeError, RecursionError):
        return False


def check_profiles(profiles):
    if not isinstance(profiles, dict) or len(profiles) > PAGE_SIZE:
        raise ValueError("Invalid inventory page")
    for name, ops in profiles.items():
        token(name)
        if ops not in (["verify"], ["verify", "analyze"]):
            raise ValueError("Invalid capability")


def inventory_page(db, node, body):
    batch = identifier(body["batch"])
    offset = body["offset"]
    profiles = body["profiles"]
    check_profiles(profiles)
    if (
        type(offset) is not int
        or offset < 0
        or not profiles
        or offset + len(profiles) > MAX_PROFILES
    ):
        raise ValueError("Invalid profile range")
    saved = {}
    if offset:
        row = db.execute(
            "SELECT profiles FROM inventory_pages WHERE node=? AND batch=?",
            (node, batch),
        ).fetchone()
        if not row:
            raise ValueError("No matching inventory upload")
        saved = json.loads(row[0])
        if len(saved) != offset or saved.keys() & profiles.keys():
            raise ValueError("Unexpected inventory offset or duplicate")
    saved.update(profiles)
    db.execute(
        "INSERT OR REPLACE INTO inventory_pages VALUES (?,?,?)",
        (node, batch, canonical(saved)),
    )
    return {"state": "staged", "received": len(saved)}


def accept_inventory(db, node, body):
    info = body["inventory"]
    if (
        not isinstance(info, dict)
        or set(info) != {"system", "cpus", "profiles"}
        or info["system"] not in ("win32", "linux", "other")
        or type(info["cpus"]) is not int
        or not 1 <= info["cpus"] <= 65536
    ):
        raise ValueError("Invalid inventory")
    check_profiles(info["profiles"])
    if "batch" in body:
        row = db.execute(
            "SELECT profiles FROM inventory_pages WHERE node=? AND batch=?",
            (node, identifier(body["batch"])),
        ).fetchone()
        if (
            not row
            or info["profiles"]
            or hashlib.sha256(row[0].encode()).hexdigest() != body["profiles_sha256"]
        ):
            raise ValueError("Incomplete inventory")
        info = dict(info, profiles=json.loads(row[0]))
    db.execute("DELETE FROM inventory_pages WHERE node=?", (node,))
    db.execute("UPDATE nodes SET inventory=? WHERE name=?", (canonical(info), node))


class Fleet:
    def __init__(self, root, *, readonly=False):
        self.root = plain_path(Path(root))
        self.readonly = readonly
        if readonly:
            self.path = plain_path(self.root / "dispatch.sqlite")
            return
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = plain_path(self.root / "dispatch.sqlite")
        with self.transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS nodes (name TEXT PRIMARY KEY, fingerprint TEXT UNIQUE, key_path TEXT, key_hash TEXT UNIQUE, revoked INTEGER, last_seen REAL, inventory TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY,node TEXT,body TEXT,mac TEXT,state TEXT,updated REAL,result TEXT)"
            )
            from handlers.campaign import initialize

            initialize(db)
            db.execute(
                "CREATE TABLE IF NOT EXISTS queue_proofs(task TEXT PRIMARY KEY, mac TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS inventory_pages(node TEXT PRIMARY KEY,batch TEXT,profiles TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS certificate_history(pin TEXT PRIMARY KEY,node TEXT,start REAL,end REAL)"
            )
            db.execute(
                "INSERT OR IGNORE INTO certificate_history SELECT fingerprint,name,NULL,NULL FROM nodes"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS receipts (task TEXT PRIMARY KEY, mac TEXT)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS dispatch ON tasks(node,state)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires REAL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS audit (at REAL,actor TEXT,action TEXT,subject TEXT)"
            )

    @contextmanager
    def transaction(self):
        for suffix in ("", "-journal", "-wal", "-shm"):
            path = plain_path(Path(str(self.path) + suffix))
            if path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
                raise PermissionError("Unsafe dispatch database file")
        db = (
            sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)
            if self.readonly else sqlite3.connect(self.path, timeout=5)
        )
        db.row_factory = sqlite3.Row
        try:
            with db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN" if self.readonly else "BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def audit(self, db, actor, action, subject):
        db.execute(
            "INSERT INTO audit VALUES(?,?,?,?)", (time.time(), actor, action, subject)
        )

    def register(self, node, fingerprint, key_path, certificate=None):
        key_path = plain_path(key_path)
        digest = hashlib.sha256(secret(key_path)).hexdigest()
        if not re.fullmatch("[0-9a-f]{64}", fingerprint):
            raise ValueError("Invalid certificate fingerprint")
        with self.transaction() as db:
            try:
                self.store_certificate(db, node, fingerprint, certificate)
                db.execute(
                    "INSERT INTO nodes VALUES(?,?,?,?,0,NULL,NULL)",
                    (token(node), fingerprint, str(key_path), digest),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    "Node, certificate or pairing key already registered"
                ) from exc
            self.audit(db, principal(), "register", node)

    def store_certificate(self, db, node, pin, certificate):
        start = end = None
        if certificate is not None:
            start, end = certificate["start"], certificate["end"]
            if pin != certificate["fingerprint"] or not start <= time.time() < end:
                raise ValueError("Invalid certificate or validity period")
        db.execute(
            "INSERT INTO certificate_history VALUES (?,?,?,?)", (pin, node, start, end)
        )

    def rotate(self, node, previous, certificate):
        pin = certificate["fingerprint"]
        if not valid_digest(previous) or not valid_digest(pin) or pin == previous:
            raise ValueError("Supply a different certificate")
        with self.transaction() as db:
            self.expire(db)
            self.credentials(db, node, previous)
            if db.execute(
                "SELECT 1 FROM tasks WHERE node=? AND state IN ('accepted','cancelling')",
                (node,),
            ).fetchone():
                raise ValueError("Wait for active work before planned rotation")
            try:
                self.store_certificate(db, node, pin, certificate)
            except sqlite3.IntegrityError as exc:
                raise ValueError("Certificate already used or retired") from exc
            db.execute(
                "UPDATE nodes SET fingerprint=?,last_seen=NULL,inventory=NULL WHERE name=?",
                (pin, node),
            )
            db.execute("DELETE FROM inventory_pages WHERE node=?", (node,))
            self.audit(db, principal(), f"rotate {previous} -> {pin}", node)

    def revoke(self, node):
        with self.transaction() as db:
            if not db.execute(
                "UPDATE nodes SET revoked=1 WHERE name=?", (node,)
            ).rowcount:
                raise ValueError("Unknown node")
            db.execute(
                "UPDATE tasks SET state=CASE WHEN state='queued' THEN 'cancelled' ELSE 'unknown' END,updated=? WHERE node=? AND state IN ('queued','accepted','cancelling')",
                (time.time(), node),
            )
            db.execute("DELETE FROM inventory_pages WHERE node=?", (node,))
            self.audit(db, principal(), "revoke", node)

    def credentials(self, db, node, fingerprint=None):
        row = db.execute(
            "SELECT * FROM nodes WHERE name=? AND revoked=0", (token(node),)
        ).fetchone()
        if row is None or (
            fingerprint is not None and row["fingerprint"] != fingerprint
        ):
            raise PermissionError("Unregistered or revoked identity")
        key = secret(row["key_path"])
        if hashlib.sha256(key).hexdigest() != row["key_hash"]:
            raise PermissionError("Pairing key changed")
        return key

    def submit(self, nodes, operation, profile, ttl):
        if not nodes or len(set(nodes)) != len(nodes):
            raise ValueError("Supply unique target nodes")
        with self.transaction() as db:
            return self.enqueue(db, nodes, operation, profile, ttl)

    def enqueue(self, db, nodes, operation, profile, ttl, *, campaign=None):
        run = str(uuid4())
        tasks = []
        for node in nodes:
            key = self.credentials(db, node)
            cert = db.execute(
                "SELECT start,end FROM certificate_history c JOIN nodes n ON c.pin=n.fingerprint WHERE n.name=?",
                (node,),
            ).fetchone()
            if cert and cert[0] is not None and not cert[0] <= time.time() < cert[1]:
                raise PermissionError(
                    "Executor certificate is outside its validity period"
                )
            task = dict(
                node=node,
                profile=profile,
                operation=operation,
                issued=datetime.now(timezone.utc).isoformat(),
                ttl=ttl,
                run_id=run,
                task_id=str(uuid4()),
                attempt_id=str(uuid4()),
            )
            valid_task(task, node)
            db.execute(
                "INSERT INTO tasks VALUES(?,?,?,?,'queued',?,NULL)",
                (
                    task["task_id"],
                    node,
                    canonical(task),
                    tag(key, "task", task),
                    time.time(),
                ),
            )
            binding = tag(
                key, "queue-v1", dict(task=task["task_id"], campaign=campaign)
            )
            db.execute(
                "INSERT INTO queue_proofs VALUES (?,?)", (task["task_id"], binding)
            )
            self.audit(db, "controller" if campaign else principal(), "submit", task["task_id"])
            tasks.append(task)
        return tasks

    def transition(self, db, actor, task_id, state):
        db.execute(
            "UPDATE tasks SET state=?,updated=? WHERE id=?",
            (state, time.time(), task_id),
        )
        self.audit(db, actor, state, task_id)

    def reconcile(self):
        """Settle persisted deadlines and dependencies without reissuing accepted tasks."""
        from handlers.campaign import advance_all

        with self.transaction() as db:
            self.expire(db)
            advance_all(self, db)

    def expire(self, db):
        for row in db.execute(
            "SELECT * FROM tasks WHERE state IN ('queued','accepted','cancelling')"
        ).fetchall():
            if row["state"] == "queued":
                if not valid_task(json.loads(row["body"]), row["node"]).accepts(
                    datetime.now(timezone.utc)
                ):
                    self.transition(db, "controller", row["id"], "expired")
            elif time.time() - row["updated"] > LEASE:
                self.transition(db, "controller", row["id"], "unknown")

    def cancel(self, task_id, *, rights=None):
        with self.transaction() as db:
            self.expire(db)
            row = db.execute(
                "SELECT state,node FROM tasks WHERE id=?", (identifier(task_id),)
            ).fetchone()
            if rights is not None and rights.role != "administrator":
                if not row or not rights.includes([row["node"]]):
                    raise PermissionError("Task outside authorized executor groups")
                if db.execute("SELECT 1 FROM campaign_steps WHERE task=?", (task_id,)).fetchone():
                    raise PermissionError("Use campaign cancel for campaign tasks")
            if not row or row["state"] not in ("queued", "accepted"):
                raise ValueError("Task is not queued or active")
            self.transition(
                db,
                principal(),
                task_id,
                "cancelled" if row["state"] == "queued" else "cancelling",
            )

    def inventory(self, db, *, warn_before=DEFAULT_WARNING):
        result = []
        for r in db.execute(
            "SELECT n.*,c.start,c.end FROM nodes n LEFT JOIN certificate_history c ON c.pin=n.fingerprint ORDER BY n.name"
        ):
            cert = (
                validity(r["start"], r["end"], warn_before=warn_before)
                if r["start"] is not None
                else {"validity": "unknown"}
            )
            age = time.time() - r["last_seen"] if r["last_seen"] is not None else None
            info = json.loads(r["inventory"] or "null")
            health = (
                "revoked"
                if r["revoked"]
                else (
                    cert["validity"]
                    if cert["validity"] in ("expired", "not_yet_valid")
                    else (
                        "never_seen"
                        if age is None
                        else "online" if 0 <= age <= LEASE else "offline"
                    )
                )
            )
            result.append(
                dict(
                    node=r["name"],
                    fingerprint=r["fingerprint"],
                    revoked=bool(r["revoked"]),
                    last_seen=r["last_seen"],
                    online=health == "online",
                    health=health,
                    certificate=cert,
                    seconds_since_contact=age,
                    profile_count=len(info["profiles"]) if info else 0,
                    inventory=info,
                )
            )
        return result

    def view(self, kind, run=None, *, warn_before=DEFAULT_WARNING, rights=None):
        with self.transaction() as db:
            if kind == "inventory":
                return self.inventory(db, warn_before=warn_before)
            if not self.readonly:
                self.expire(db)
            if kind == "audit":
                return [
                    dict(r)
                    for r in db.execute(
                        "SELECT * FROM audit ORDER BY rowid DESC LIMIT 500"
                    )
                ]
            records = []
            for row in db.execute(
                """SELECT t.*,t.id AS task,r.mac AS receipt FROM tasks t
                LEFT JOIN receipts r ON r.task=t.id ORDER BY t.rowid DESC"""
            ):
                task = json.loads(row["body"])
                if rights is not None and rights.role != "administrator":
                    if row["node"] != task.get("node") or not rights.includes([row["node"]]):
                        continue
                if run and task["run_id"] != run:
                    continue
                state = row["state"]
                if state == "passed" and not confirmed(self, db, row, task):
                    state = "needs_verification"
                records.append(
                    dict(
                        **task,
                        state=state,
                        updated=row["updated"],
                        result=json.loads(row["result"] or "null"),
                    )
                )
            return records

    def exchange(self, request, fingerprint):
        with self.transaction() as db:
            if not isinstance(fingerprint, str) or not re.fullmatch(
                "[0-9a-f]{64}", fingerprint
            ):
                raise PermissionError("Missing authenticated certificate")
            node = request["node"]
            key = self.credentials(db, node, fingerprint)
            dates = db.execute(
                "SELECT start,end FROM certificate_history WHERE pin=?", (fingerprint,)
            ).fetchone()
            if (
                dates
                and dates[0] is not None
                and not dates[0] <= time.time() < dates[1]
            ):
                raise PermissionError("Executor certificate outside validity period")
            body = request["body"]
            if not hmac.compare_digest(request["mac"], tag(key, "request", body)):
                raise PermissionError("Invalid request authentication")
            if type(body["sent"]) is not int or abs(time.time() - body["sent"]) > 60:
                raise PermissionError("Stale exchange")
            db.execute("DELETE FROM nonces WHERE expires<?", (time.time(),))
            db.execute(
                "INSERT INTO nonces VALUES (?,?)",
                (identifier(body["nonce"]), time.time() + 125),
            )
            self.expire(db)
            if body["action"] not in ("probe", "inventory_page"):
                db.execute(
                    "UPDATE nodes SET last_seen=? WHERE name=?", (time.time(), node)
                )
            if body["action"] == "result":
                from handlers.campaign import advance_all

                advance_all(self, db)
            reply = self.handle(db, node, body, key)
            reply["nonce"] = body["nonce"]
            return {"body": reply, "mac": tag(key, "response", reply)}

    def handle(self, db, node, body, key):
        if body["action"] == "probe":
            return {"state": "authenticated", "node": node}
        if body["action"] == "inventory_page":
            return inventory_page(db, node, body)
        if body["action"] == "poll":
            from handlers.campaign import advance_all

            advance_all(self, db)
            accept_inventory(db, node, body)
            if db.execute(
                "SELECT 1 FROM tasks WHERE node=? AND state IN ('accepted','cancelling')",
                (node,),
            ).fetchone():
                return {"state": "busy"}
            row = db.execute(
                """SELECT * FROM tasks WHERE node=? AND state='queued'
                AND NOT EXISTS (SELECT 1 FROM campaign_steps s LEFT JOIN campaigns c ON c.id=s.cid
                WHERE s.task=tasks.id AND (c.id IS NULL OR c.phase!='running')) ORDER BY rowid LIMIT 1""",
                (node,),
            ).fetchone()
            if not row:
                return {"state": "idle"}
            task = json.loads(row["body"])
            valid_task(task, node)
            if task["task_id"] != row["id"] or not hmac.compare_digest(
                row["mac"], tag(key, "task", task)
            ):
                raise PermissionError("Queued task integrity failed")
            link = db.execute(
                "SELECT cid,name FROM campaign_steps WHERE task=?", (row["id"],)
            ).fetchone()
            proof = db.execute(
                "SELECT mac FROM queue_proofs WHERE task=?", (row["id"],)
            ).fetchone()
            expected = tag(
                key,
                "queue-v1",
                dict(task=row["id"], campaign=list(link) if link else None),
            )
            if (
                not proof
                or not isinstance(proof[0], str)
                or not hmac.compare_digest(proof[0].encode(), expected.encode())
            ):
                self.transition(db, "controller", row["id"], "cancelled")
                return {"state": "idle"}
            self.transition(db, node, row["id"], "accepted")
            return {
                "state": "accepted",
                "task": task,
                "signature": row["mac"],
            }

        task_id = identifier(body["task_id"])
        row = db.execute(
            "SELECT * FROM tasks WHERE node=? AND id=?", (node, task_id)
        ).fetchone()
        if not row or json.loads(row["body"])["attempt_id"] != body["attempt_id"]:
            raise PermissionError("Wrong task or attempt")
        if body["action"] == "heartbeat":
            if row["state"] == "accepted":
                db.execute(
                    "UPDATE tasks SET updated=? WHERE id=?", (time.time(), task_id)
                )
            return {"state": row["state"]}
        if body["action"] != "result":
            raise ValueError("Unknown action")
        result = body["result"]
        task = json.loads(row["body"])
        valid_task(task, node)
        if task["task_id"] != task_id or not hmac.compare_digest(
            row["mac"], tag(key, "task", task)
        ):
            raise PermissionError("Result task integrity failed")
        validate_summary(result, task["operation"])
        if result["task_id"] != task_id or result["attempt_id"] != body["attempt_id"]:
            raise PermissionError("Result identity mismatch")
        if row["result"] == canonical(result):
            receipt = db.execute(
                "SELECT mac FROM receipts WHERE task=?", (task_id,)
            ).fetchone()
            if not receipt or not hmac.compare_digest(
                receipt[0], tag(key, "receipt", result)
            ):
                raise PermissionError("Result receipt missing or changed")
            return {"state": "recorded"}
        if row["state"] not in (*ACTIVE, "unknown"):
            raise ValueError("Result conflict")
        db.execute(
            "INSERT INTO receipts VALUES (?,?)", (task_id, tag(key, "receipt", result))
        )
        db.execute("UPDATE tasks SET result=? WHERE id=?", (canonical(result), task_id))
        if row["state"] == "unknown":
            self.audit(db, node, "late_result_" + result["status"], task_id)
        elif row["state"] == "cancelling" and result["status"] != "cancelled":
            self.transition(db, node, task_id, "unknown")
            self.audit(db, node, "result_after_cancel_" + result["status"], task_id)
        else:
            self.transition(db, node, task_id, result["status"])
        return {"state": "recorded"}
