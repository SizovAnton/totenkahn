from contextlib import contextmanager
import io
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from uuid import uuid4, UUID

from handlers.manual_console import next_key, progress
from handlers.cli_help import HelpfulParser
from handlers.cli_result import emit_result, status_code
from handlers.observation_report import combined, segment_record
from handlers.installation import plain_path, installation_lock
from handlers.runtime_paths import data_root
from handlers.workload import Workload


def boot_time():
    if os.name != "nt":
        return None
    import ctypes

    uptime = getattr(ctypes, "windll").kernel32.GetTickCount64
    uptime.restype = ctypes.c_ulonglong
    return time.time() - uptime() / 1000


def now():
    return datetime.now(timezone.utc).isoformat()


class Observation:
    def __init__(self, root, identifier):
        if str(UUID(identifier)) != identifier:
            raise ValueError("Expected the session UUID from session list")
        self.folder = plain_path(root / identifier)
        self.db = plain_path(self.folder / "control.sqlite")
        self.id = identifier
        self.count = 0
        self.raw_bytes = 0
        self.rotate = False

    def _check_database(self, create):
        plain_path(self.folder)
        for suffix in ("", "-journal", "-wal", "-shm"):
            path = Path(str(self.db) + suffix)
            # A journal can be unlinked between Windows opening it for
            # metadata and reporting the link count. Never open it unchecked.
            for attempt in range(3):
                try:
                    info = path.lstat()
                except FileNotFoundError:
                    if not suffix and not create:
                        raise ValueError("Unknown observation") from None
                    break
                attrs = getattr(info, "st_file_attributes", 0)
                regular = stat.S_ISREG(info.st_mode) and not (
                    attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT
                )
                if regular and info.st_nlink == 1:
                    break
                if suffix and regular and info.st_nlink == 0 and attempt < 2:
                    time.sleep(0.01)
                    continue
                raise PermissionError(
                    f"Unsafe observation database file: {path.name} "
                    f"(mode={info.st_mode:#o}, links={info.st_nlink}, attributes={attrs:#x})"
                )

    @contextmanager
    def transaction(self, create=False, *, read_only=False):
        self._check_database(create)
        mode = "ro" if read_only else "rwc" if create else "rw"
        db = sqlite3.connect(f"{self.db.as_uri()}?mode={mode}", uri=True, timeout=5)
        try:
            with db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN" if read_only else "BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def initialize(self, duration):
        self.folder.mkdir(parents=True, mode=0o700)
        with self.transaction(True) as db:
            db.execute(
                "CREATE TABLE state (phase TEXT, desired TEXT, remaining REAL, updated TEXT)"
            )
            db.execute(
                "INSERT INTO state VALUES ('starting','running',?,?)", (duration, now())
            )
            db.execute("CREATE TABLE history (at TEXT, action TEXT, detail TEXT)")
            self.record(db, "starting", duration_seconds=duration, boot=boot_time())

    def record(self, db, action, **detail):
        db.execute(
            "INSERT INTO history VALUES (?,?,?)", (now(), action, json.dumps(detail))
        )

    def status(self, history=True):
        with self.transaction(read_only=True) as db:
            phase, desired, left, updated = db.execute("SELECT * FROM state").fetchone()
            result = dict(
                session_id=self.id,
                phase=phase,
                requested=desired,
                remaining_seconds=left,
                updated_at=updated,
                directory=str(self.folder),
            )
            result["events"] = sum(
                json.loads(r[0]).get("events", 0)
                for r in db.execute("SELECT detail FROM history WHERE action='segment'")
            )
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='progress'"
            ).fetchone():
                result["events"] += db.execute("SELECT count FROM progress").fetchone()[
                    0
                ]
            result["detach_generation"] = db.execute(
                "SELECT count(*) FROM history WHERE action='detach'"
            ).fetchone()[0]
            last_boot = db.execute(
                "SELECT detail FROM history WHERE action IN ('starting','recovery') AND detail LIKE '%boot%' ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            boot = json.loads(last_boot[0]).get("boot") if last_boot else None
            result["coverage"] = (
                "incomplete"
                if db.execute(
                    "SELECT 1 FROM history WHERE action IN ('paused','error','recovery','interrupted','heartbeat_gap') OR (action='segment' AND detail LIKE '%rotate%') LIMIT 1"
                ).fetchone()
                else "pending_verification" if phase == "completed" else "in_progress"
            )
            if phase == "error":
                last = db.execute(
                    "SELECT detail FROM history WHERE action='error' ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
                result["reason"] = (json.loads(last[0]).get("reason") if last else None) or "Worker failed"
            if history:
                result["history"] = [
                    dict(at=t, action=a, **json.loads(d))
                    for t, a, d in db.execute("SELECT * FROM history ORDER BY rowid")
                ]
        age = (
            datetime.now(timezone.utc) - datetime.fromisoformat(updated)
        ).total_seconds()
        if phase in ("running", "paused", "starting", "finishing"):
            current = boot_time()
            if boot is not None and current is not None and abs(current - boot) > 120:
                result.update(
                    phase="heartbeat_overdue",
                    reason="Possible host restart or clock change",
                )
            elif age > 120 or age < -5:
                result.update(
                    phase="heartbeat_overdue",
                    reason="Worker heartbeat overdue or clock changed",
                )
        if result["phase"] in ("heartbeat_overdue", "error"):
            result["coverage"] = "incomplete"
            result["worker_log"] = str(self.folder / "worker.log")
            can_recover = desired != "stop" and left != 0
            result["next_action"] = (
                f"Inspect worker.log. If the worker stopped, use session recover {self.id} "
                f"or session stop {self.id}." if can_recover else
                f"Inspect worker.log. If the worker stopped, use session stop {self.id}."
            )
        return result

    def close_interrupted(self, state):
        with installation_lock(self.folder / "worker"):
            with self.transaction() as db:
                self.check_interrupted(db, state)
                self.signal_segments()
                self.clear_progress(db)
                db.execute(
                    "UPDATE state SET phase='completed',desired='stop',updated=?",
                    (now(),),
                )
                self.record(
                    db,
                    "interrupted",
                    last_update=state["updated_at"],
                    coverage="incomplete",
                )
                self.record(
                    db, "completed", reason="Interrupted collection closed by operator"
                )

    def signal_segments(self):
        for segment in plain_path(self.folder / "segments").glob("*"):
            if segment.is_dir():
                signal = plain_path(segment / "collector.stop")
                if not signal.exists():
                    signal.touch(exist_ok=False)

    def check_interrupted(self, db, state):
        phase, desired, updated = db.execute(
            "SELECT phase,desired,updated FROM state"
        ).fetchone()
        if (
            phase == "completed"
            or updated != state["updated_at"]
            or desired != state["requested"]
        ):
            raise ValueError("Session changed. Check status and retry.")

    def clear_progress(self, db):
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='progress'").fetchone():
            db.execute("UPDATE progress SET count=0")

    def request(self, action):
        state = self.status(False)
        if state["phase"] in ("heartbeat_overdue", "error") and action != "detach":
            if action == "stop":
                return self.close_interrupted(state)
            raise ValueError(
                "Use session recover UUID or session stop UUID after interruption"
            )
        with self.transaction() as db:
            phase, desired = db.execute("SELECT phase,desired FROM state").fetchone()
            if action == "detach":
                self.record(db, "detach")
                return
            if phase in ("completed", "error") or desired == "stop":
                raise ValueError("Session has already stopped or is stopping")
            if (
                action != "stop"
                and (phase, desired)
                != {"pause": ("running", "running"), "resume": ("paused", "paused")}[
                    action
                ]
            ):
                raise ValueError("Wait for a confirmed running or paused state")
            target = {"pause": "paused", "resume": "running", "stop": "stop"}[action]
            db.execute("UPDATE state SET desired=?", (target,))
            self.record(db, "request_" + action)

    def update(self, phase, **detail):
        with self.transaction() as db:
            db.execute("UPDATE state SET phase=?,updated=?", (phase, now()))
            self.record(db, phase, **detail)

    def checkpoint(self, stream, raw, event_count):
        stream.write(raw.rstrip() + "\n")
        stream.flush()
        if isinstance(stream, io.TextIOWrapper) and self.count % 128 == 0:
            os.fsync(stream.fileno())
        self.count += event_count
        self.raw_bytes += len(raw.encode("utf-8"))
        self.rotate = self.count >= 5000 or self.raw_bytes >= 32 * 1024**2

    def snapshot(self):
        values = {}
        for name in ("rule.yaml", "context.json"):
            path = plain_path(self.folder / name)
            if name == "context.json" and not path.exists():
                continue
            if not path.is_file() or path.stat().st_nlink != 1:
                raise PermissionError("Missing or linked session input")
            with path.open("rb") as stream:
                values[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        return values

    def seal(self):
        hashes = self.snapshot()
        with self.transaction() as db:
            db.execute(
                "CREATE TABLE inputs(id INTEGER PRIMARY KEY CHECK(id=1), hashes TEXT)"
            )
            db.execute("INSERT INTO inputs VALUES(1,?)", (json.dumps(hashes),))

    def verify_inputs(self):
        with self.transaction(read_only=True) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='inputs'"
            ).fetchone():
                raise PermissionError(
                    "Legacy session has no input hashes. Start a new observation."
                )
            row = db.execute("SELECT hashes FROM inputs WHERE id=1").fetchone()
        if not row or self.snapshot() != json.loads(row[0]):
            raise PermissionError("Session inputs changed. Start a new observation.")

    def recover(self):
        with installation_lock(self.folder / "worker"):
            state = self.status()
            if (
                state["phase"] not in ("heartbeat_overdue", "error")
                or state["requested"] == "stop"
                or state["remaining_seconds"] == 0
            ):
                raise ValueError(
                    "Recovery requires an interrupted observation with remaining time"
                )
            self.verify_inputs()
            with self.transaction() as db:
                self.check_interrupted(db, state)
                self.signal_segments()
                self.clear_progress(db)
                db.execute("UPDATE state SET phase='starting',updated=?", (now(),))
                self.record(
                    db,
                    "recovery",
                    coverage="incomplete",
                    last_update=state["updated_at"],
                    reason=state.get("reason", "Interrupted worker"),
                    boot=boot_time(),
                )

    def wait(self, stop_file, cancel):
        try:
            return self.wait_for_request(stop_file, cancel)
        finally:
            stop_file.touch()

    def wait_for_request(self, stop_file, cancel):
        with self.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS progress(count INTEGER)")
            db.execute("DELETE FROM progress")
            db.execute("INSERT INTO progress VALUES(0)")
        remaining = self.status(False)["remaining_seconds"]
        self.update("running", evidence=str(stop_file.parent))
        start = time.monotonic()
        previous = start
        previous_wall = time.time()
        guard = Workload()
        guard.bind(stop_file.parent)
        while not cancel.is_set():
            guard.check()
            current = time.monotonic()
            wall = time.time()
            elapsed = current - previous
            drift = wall - previous_wall - elapsed
            if elapsed > 120 or abs(drift) > 5:
                with self.transaction() as db:
                    self.record(
                        db,
                        "heartbeat_gap",
                        elapsed_seconds=elapsed,
                        clock_drift=drift,
                        coverage="incomplete",
                    )
            previous, previous_wall = current, wall
            left = None if remaining is None else max(0, remaining - (current - start))
            with self.transaction() as db:
                desired = db.execute("SELECT desired FROM state").fetchone()[0]
                db.execute("UPDATE state SET remaining=?,updated=?", (left, now()))
                db.execute("UPDATE progress SET count=?", (self.count,))
            if left == 0 or desired != "running" or self.rotate:
                reason = (
                    "duration"
                    if left == 0
                    else ("rotate" if desired == "running" else desired)
                )
                self.update("finishing", reason=reason)
                return reason
            cancel.wait(0.5)
        return False

    def run(self, entry):
        with installation_lock(self.folder / "worker"):
            if self.status(False)["phase"] != "starting":
                raise ValueError("Session already started")
            original = sys.argv
            try:
                while True:
                    if self.status(False)["requested"] == "stop":
                        break
                    if self.status(False)["requested"] == "paused":
                        self.update("paused", coverage="No collection during gap")
                        while self.status(False)["requested"] == "paused":
                            time.sleep(0.5)
                            with self.transaction() as db:
                                db.execute("UPDATE state SET updated=?", (now(),))
                        continue
                    self.verify_inputs()
                    self.count = self.raw_bytes = 0
                    self.rotate = False
                    self.update("starting")
                    sys.argv = [
                        original[0],
                        "--manual",
                        "--rule",
                        str(self.folder / "rule.yaml"),
                    ]
                    context = self.folder / "context.json"
                    if context.is_file():
                        sys.argv += ["--test-context", str(context)]
                    reason = entry(observation=self)
                    if reason in ("stop", "duration"):
                        break
                    if reason not in ("paused", "rotate"):
                        raise RuntimeError("Unexpected collector completion")
                    if reason == "rotate":
                        self.update(
                            "finishing",
                            coverage="Segment rollover. Check timestamps for gaps.",
                        )
                self.update("completed")
            except BaseException as exc:
                reason = f"Collector exited with code {exc.code}" if isinstance(exc, SystemExit) else str(exc)
                self.update("error", reason=reason or type(exc).__name__, coverage="incomplete")
                raise
            finally:
                sys.argv = original

    def segment(self, folder, report, reason):
        self.verify_inputs()
        seal = segment_record(self, folder, report, reason, self.count)
        with self.transaction() as db:
            self.record(
                db,
                "segment",
                events=self.count,
                seal=seal,
                evidence=str(folder),
                report=str(report),
                reason=reason,
            )

            self.clear_progress(db)


def launch(project, args):
    if sys.platform != "win32":
        raise RuntimeError("Background collection requires Windows")
    session = Observation(data_root() / "observations", str(uuid4()))
    session.initialize(args.manual_duration)
    try:
        shutil.copyfile(args.rule, session.folder / "rule.yaml")
        if args.test_context:
            shutil.copyfile(args.test_context, session.folder / "context.json")
        session.seal()
    except Exception as exc:
        session.update("error", reason=str(exc))
        raise
    try:
        with progress(f"Worker startup check {session.id} (poll up to 10s)"):
            return spawn(project, session)
    except KeyboardInterrupt:
        print(f"Check worker state: totenkahn session status {session.id}", file=sys.stderr)
        raise


def spawn(project, session):
    generation = "SELECT count(*) FROM history WHERE action='recovery'"
    with session.transaction(read_only=True) as db:
        initial = db.execute(generation).fetchone()[0]
    try:
        cmd = [sys.executable]
        if not getattr(sys, "frozen", False):
            cmd += ["-B", str(project / "main.py")]
        with plain_path(session.folder / "worker.log").open("ab") as log:
            child = subprocess.Popen(
                [*cmd, "session", "_worker", session.id],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                env=dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1"),
                creationflags=0x8 | 0x200,
            )
    except Exception as exc:
        session.update("error", reason=str(exc))
        raise
    state = session.status(False)
    deadline = time.monotonic() + 10
    for _ in range(100):
        if state["phase"] != "starting" or child.poll() is not None or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
        state = session.status(False)
    exited = child.poll() is not None
    if exited:
        state = session.status(False)
    if exited and state["phase"] in (
        "starting",
        "running",
        "paused",
        "finishing",
    ):
        # A concurrent recovery can already own this observation.
        with session.transaction() as db:
            phase, updated = db.execute("SELECT phase,updated FROM state").fetchone()
            if (
                db.execute(generation).fetchone()[0] == initial
                and (phase, updated) == (state["phase"], state["updated_at"])
            ):
                db.execute("UPDATE state SET phase='error',updated=?", (now(),))
                session.record(
                    db, "error", coverage="incomplete",
                    reason=f"Worker exited during startup (exit {child.returncode}). Inspect worker.log",
                )
        state = session.status(False)
    if state["phase"] in ("starting", "heartbeat_overdue", "finishing"):
        state.update(status="needs_verification")
        state.setdefault("next_action", f"Check session status {session.id} before starting another observation.")
        code = 3
    elif state["phase"] == "error":
        state["status"] = "error"
        code = 2
    else:
        code = 0
    emit_result(state, "Background observation")
    return code


def select_session(root, action, explicit=None, interactive=True):
    if explicit:
        return Observation(root, explicit)
    eligible = {
        "resume": {"paused"},
        "pause": {"running"},
        "recover": {"heartbeat_overdue", "error"},
    }
    choices = []
    for db in sorted(root.glob("*/control.sqlite")):
        session = Observation(root, db.parent.name)
        state = session.status(False)
        if (
            state["phase"]
            in eligible.get(action, {"starting", "running", "paused", "finishing"})
            and state["requested"] != "stop"
        ):
            choices.append((session, state))
    if not choices:
        raise ValueError("No matching active session. Use session list.")
    if len(choices) == 1:
        return choices[0][0]
    if not interactive or not sys.stdin.isatty():
        raise ValueError("Multiple sessions. Supply the session UUID.")
    for i, (session, state) in enumerate(choices, 1):
        print(i, session.id, state["phase"], state["events"], "events")
    number = int(input("Select session number: "))
    if not 1 <= number <= len(choices):
        raise ValueError("Invalid selection")
    return choices[number - 1][0]


def monitor(session, interactive):
    if interactive:
        if sys.platform != "win32" or not sys.stdin.isatty():
            raise ValueError("Attach requires an interactive Windows terminal")
        print("p/P pause | r/R resume | Enter stop | d/D detach", flush=True)
    state = session.status(False)
    initial = state["detach_generation"]
    last = None
    refresh = 0
    cause = None
    try:
        while True:
            if time.monotonic() >= refresh:
                state = session.status(False)
                refresh = time.monotonic() + 0.5
                left = state["remaining_seconds"]
                print(
                    f"\r{session.id}  [{state['phase'].upper()}]  events={state['events']}  remaining={round(left) if left is not None else 'unlimited'}       ",
                    end="", flush=True,
                )
                if state["phase"] in ("completed", "error", "heartbeat_overdue"):
                    break
                if state["detach_generation"] != initial:
                    cause = "session detach"
                    break
            if interactive:
                key = next_key()
                if key == "d":
                    cause = "d/D"
                    state = session.status(False)
                    break
                if key in ("p", "r", "\r") and key != last:
                    try:
                        session.request({"p": "pause", "r": "resume", "\r": "stop"}[key])
                        last = key
                    except ValueError as exc:
                        print("\n", exc)
                    refresh = 0
                elif key is None:
                    last = None
            time.sleep(0.05 if interactive else 0.5)
    except KeyboardInterrupt:
        print(f"\n[INTERRUPTED] Ctrl+C. Check: totenkahn session status {session.id}")
        return 130
    print()
    if state["phase"] in ("error", "heartbeat_overdue"):
        print(state["reason"], state["next_action"], file=sys.stderr)
        return 2
    if state["phase"] == "completed":
        print(f"[COMPLETED] {session.id}")
    elif cause:
        left = state["remaining_seconds"]
        print(f"[DETACHED] {cause}  {session.id}  [{state['phase'].upper()}]  "
              f"remaining={round(left) if left is not None else 'unlimited'}")
        for action in ("attach", "resume" if state["phase"] == "paused" else "pause", "stop"):
            print(f"totenkahn session {action} {session.id}")
    return 0


def dispatch(argv, entry):
    parser = HelpfulParser(
        prog="totenkahn session",
        description="Omit UUID to select an active observation. Attach: P pause, R resume, Enter stop, D detach. Watch is read-only. Recover explicitly starts a new interval after an interruption. Use stop UUID to close a dead worker without resuming. Use report UUID [--output NEW.json] for verified intervals, gaps and decisions. Exit 3 means incomplete or uncertain.",
    )
    actions = "list status attach detach watch pause resume stop recover report".split()
    parser.add_argument(
        "action", choices=actions + ["_worker"], metavar="|".join(actions)
    )
    parser.add_argument("id", nargs="?")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    from handlers.access import local

    local("session", args)
    if args.output and args.action != "report":
        parser.error("--output requires report UUID")
    if args.action == "report" and not args.id:
        parser.error("Use session report UUID")
    root = data_root() / "observations"
    if args.action == "list":
        if args.id:
            parser.error("list takes no session ID")
        result = {
            "sessions": [
                Observation(root, p.parent.name).status(False)
                for p in sorted(root.glob("*/control.sqlite"))
            ]
        }
    else:
        if args.action in ("recover", "_worker") and (
            not args.id or sys.platform != "win32"
        ):
            parser.error("Requires Windows and an explicit observation UUID")
        session = select_session(root, args.action, args.id, not args.json)
        if args.action == "report":
            result = combined(session)
            if args.output:
                with plain_path(args.output).open("x", encoding="utf-8") as file:
                    json.dump(result, file, indent=2, allow_nan=False)
            emit_result(result, "Manual session report", json_output=args.json)
            return status_code(result["status"])
        if args.action == "_worker":
            session.run(entry)
            return 0
        if args.action in ("attach", "watch", "recover") and args.json:
            parser.error("Use status --json for a single snapshot")
        if args.action == "recover":
            session.recover()
            return spawn(Path(sys.argv[0]).resolve().parent, session)
        if args.action in ("attach", "watch"):
            return monitor(session, args.action == "attach")
        if args.action != "status":
            session.request(args.action)
        result = session.status()
        if result["phase"] in ("heartbeat_overdue", "error"):
            result["status"] = "needs_verification"
    emit_result(result, "Manual observations", json_output=args.json)
    return 3 if result.get("status") == "needs_verification" else 0
