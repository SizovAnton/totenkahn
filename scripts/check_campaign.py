from pathlib import Path
import io
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from check_fleet import Local
from handlers.campaign import create, inspect_campaign, validate
from handlers.fleet import Fleet
from handlers.manual_sessions import Observation, select_session, monitor


class CampaignTests(unittest.TestCase):

    def test_plan_integrity_before_dispatch_and_rerun(self):
        from handlers.campaign import rerun

        cid = create(self.store, self.detection_plan())
        with self.store.transaction() as db:
            db.execute(
                "UPDATE campaigns SET plan=replace(plan,?,?) WHERE id=?",
                ('"match"', '"no_match"', cid),
            )
        self.assertEqual(self.clients["a"].take()["state"], "idle")
        report = inspect_campaign(self.store, cid)
        self.assertEqual(report["phase"], "incomplete")
        self.assertEqual(report["gate_status"], "needs_verification")
        self.assertRaises(ValueError, rerun, self.store, cid)

    def test_unsealed_history_and_changed_binding(self):
        cid = create(self.store, {"steps": [self.plan["steps"][1]]})
        self.finish("a", self.clients["a"].take()["task"])
        self.assertEqual(inspect_campaign(self.store, cid)["gate_status"], "passed")
        with self.store.transaction() as db:
            db.execute("UPDATE campaign_steps SET task=NULL WHERE cid=?", (cid,))
        self.assertEqual(
            inspect_campaign(self.store, cid, "ci")["integrity"], "needs_verification"
        )
        with self.store.transaction() as db:
            db.execute("DELETE FROM campaign_seals")
        self.assertEqual(
            inspect_campaign(self.store, cid)["gate_status"], "needs_verification"
        )

    def test_detached_task_not_dispatched(self):
        cid = create(self.store, {"steps": [self.plan["steps"][1]]})
        with self.store.transaction() as db:
            db.execute("DELETE FROM campaign_steps WHERE cid=?", (cid,))
        self.assertEqual(self.clients["a"].take()["state"], "idle")
        self.assertEqual(
            inspect_campaign(self.store, cid)["gate_status"], "needs_verification"
        )

    def test_gate_requires_confirmed_steps(self):
        from handlers.campaign import dispatch

        cid = create(self.store, {"steps": [self.plan["steps"][1]]})
        with patch("handlers.campaign.Fleet", return_value=self.store), patch(
            "handlers.campaign.emit_result"
        ) as emit:
            self.assertEqual(dispatch(["verify", cid]), 3)
            self.assertEqual(
                dispatch(["report", cid, "--output", str(self.root / "pending.json")]),
                3,
            )
            with patch("handlers.campaign.time.monotonic", side_effect=[0, 2]):
                self.assertEqual(dispatch(["wait", cid, "--timeout", "1s"]), 3)
            self.assertTrue(emit.call_args.args[0]["timed_out"])
            task = self.clients["a"].take()["task"]
            self.finish("a", task)
            for action in ("verify", "wait"):
                self.assertEqual(dispatch([action, cid]), 0)
                self.assertEqual(
                    emit.call_args.args[0]["detection_expectation"], "not_evaluated"
                )
            with self.store.transaction() as db:
                db.execute("UPDATE tasks SET result=NULL")
            self.assertEqual(dispatch(["verify", cid]), 3)

    def test_invalid_result_never_unlocks_dependency(self):
        cid = create(self.store, self.plan)
        for node in ("a", "b"):
            task = self.clients[node].take()["task"]
            self.finish(node, task)
        with self.store.transaction() as db:
            db.execute("UPDATE tasks SET result='{}' WHERE node='a'")
        self.assertNotEqual(inspect_campaign(self.store, cid)["phase"], "passed")
        self.assertEqual(self.clients["a"].take()["state"], "idle")

    def setUp(self):
        from handlers.access import Access
        from handlers.runtime_paths import data_root

        identity = patch("handlers.campaign.current", side_effect=lambda: Access(
            "controller", "test", "administrator", False, home=data_root()
        ))
        identity.start()
        self.addCleanup(identity.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = Fleet(self.root / "store")
        self.clients = {}
        for node in ("a", "b"):
            path = self.root / node
            key = node.encode() * 32
            path.write_bytes(key)
            path.chmod(0o600)
            self.store.register(node, node * 64, path)
            self.clients[node] = Local(self.store, node, key, node * 64)
        self.plan = {
            "steps": [
                dict(
                    id=name, node=node, profile="local", operation="verify", after=after
                )
                for name, node, after in [
                    ("join", "a", ["left", "right"]),
                    ("left", "a", []),
                    ("right", "b", []),
                ]
            ]
        }

    def finish(self, node, task, status="passed"):
        self.clients[node].update(
            task,
            "result",
            result=dict(
                task_id=task["task_id"],
                attempt_id=task["attempt_id"],
                status=status,
                counts={"issues": 0},
                sha256="b" * 64,
                **(
                    {
                        "proof": dict(
                            operation="verify", events=1, manifest_sha256="a" * 64
                        )
                    }
                    if status == "passed"
                    else {}
                ),
            ),
        )

    def detection_plan(self):
        return {
            "steps": [
                dict(
                    id="check",
                    node="a",
                    profile="local",
                    operation="analyze",
                    expect="match",
                ),
                dict(
                    id="follow",
                    node="b",
                    profile="local",
                    operation="verify",
                    after=["check"],
                ),
            ]
        }

    def analyze(self, matches, complete=True):
        task = self.clients["a"].take()["task"]
        result: dict = dict(
            task_id=task["task_id"],
            attempt_id=task["attempt_id"],
            status="passed" if complete else "needs_verification",
            sha256="b" * 64,
            counts=dict(
                match=matches,
                no_match=2 - matches,
                insufficient_data=0 if complete else 1,
            ),
        )
        if complete:
            result["proof"] = dict(
                operation="analyze",
                events=2,
                rule_sha256="b" * 64,
                manifest_sha256="a" * 64,
            )
        self.clients["a"].update(task, "result", result=result)
        return task

    def test_expectation_validation(self):
        for op, value in [
            ("verify", "match"),
            ("analyze", None),
            ("analyze", "passed"),
            ("analyze", False),
        ]:
            plan = self.detection_plan()
            plan["steps"][0].update(operation=op, expect=value)
            self.assertRaises(ValueError, validate, plan)

    def test_preflight_leaves_queue_empty(self):
        import time
        from handlers.campaign import preflight

        plan = self.detection_plan()
        self.assertEqual(preflight(self.store, plan)["status"], "needs_verification")
        for node, client in self.clients.items():
            cert = dict(
                fingerprint=("c" if node == "a" else "d") * 64,
                start=time.time() - 60,
                end=time.time() + 3600,
            )
            self.store.rotate(node, client.pin, cert)
            client.pin = cert["fingerprint"]
            client(
                dict(
                    action="poll",
                    inventory=dict(
                        system="linux",
                        cpus=1,
                        profiles={"local": ["verify", "analyze"]},
                    ),
                )
            )
        self.assertEqual(preflight(self.store, plan)["status"], "passed")
        plan["steps"][0]["profile"] = "missing"
        self.assertEqual(preflight(self.store, plan)["status"], "needs_verification")
        self.assertEqual(self.store.view("status"), [])
        with self.store.transaction() as db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0], 0
            )
        self.store.revoke("a")
        self.assertRaises(PermissionError, preflight, self.store, plan)

    def test_mismatch_and_rerun_history(self):
        from handlers.campaign import dispatch, rerun

        cid = create(self.store, self.detection_plan())
        self.assertRaises(ValueError, rerun, self.store, cid)
        first = self.analyze(0)
        report = inspect_campaign(self.store, cid)
        self.assertEqual(report["steps"]["check"]["processing"], "passed")
        self.assertEqual(report["steps"]["check"]["observed"], "no_match")
        self.assertEqual(report["hosts"]["a"]["detection_expectation"], "not_met")
        self.assertEqual(report["steps"]["follow"]["decision"], "skipped")
        self.assertEqual(self.clients["b"].take()["state"], "idle")
        with patch("handlers.campaign.Fleet", return_value=self.store), patch(
            "handlers.campaign.emit_result"
        ):
            self.assertEqual(dispatch(["verify", cid]), 1)
        next_id = rerun(self.store, cid)
        second = self.analyze(1)
        for key in ("task_id", "attempt_id", "run_id"):
            self.assertNotEqual(first[key], second[key])
        self.finish("b", self.clients["b"].take()["task"])
        fresh = inspect_campaign(self.store, next_id)
        self.assertEqual(fresh["previous_id"], cid)
        self.assertEqual(fresh["gate_status"], "passed")
        self.assertEqual(fresh["detection_expectation"], "met")
        self.assertEqual(inspect_campaign(self.store, cid), report)

    def test_incomplete_analysis_never_satisfies_negative(self):
        plan = self.detection_plan()
        plan["steps"][0]["expect"] = "no_match"
        cid = create(self.store, plan)
        self.analyze(0, False)
        report = inspect_campaign(self.store, cid)
        self.assertEqual(report["gate_status"], "needs_verification")
        self.assertIsNone(report["steps"]["check"]["observed"])
        self.assertEqual(report["steps"]["follow"]["decision"], "skipped")

    def test_queued_child_loses_parent_proof(self):
        cid = create(self.store, self.detection_plan())
        self.analyze(2)
        self.assertEqual(
            inspect_campaign(self.store, cid)["steps"]["follow"]["decision"], "queued"
        )
        with self.store.transaction() as db:
            db.execute("DELETE FROM receipts")
        self.assertEqual(self.clients["b"].take()["state"], "idle")
        self.assertEqual(
            inspect_campaign(self.store, cid)["gate_status"], "needs_verification"
        )

    def test_graph_validation(self):
        for bad in (
            {"after": ["join"]},
            {"after": ["bad"]},
            {"id": "left"},
            {"operation": "run"},
            {"command": "x"},
            {"ttl": "0h"},
        ):
            self.assertRaises(
                ValueError,
                validate,
                {
                    "steps": [
                        dict(self.plan["steps"][0], **bad),
                        *self.plan["steps"][1:],
                    ]
                },
            )
        self.store.revoke("b")
        with self.assertRaises(PermissionError):
            create(self.store, self.plan)
        self.assertEqual(self.store.view("status"), [])

    def test_maintenance_without_polls(self):
        cid = create(self.store, self.plan)
        self.clients["a"].take()
        self.clients["b"].take()
        with self.store.transaction() as db:
            db.execute("UPDATE tasks SET updated=0")
        fresh = Fleet(self.store.root)
        fresh.reconcile()
        fresh.reconcile()
        snapshot = Fleet(self.store.root, readonly=True)
        result = inspect_campaign(snapshot, cid, "ci")
        self.assertEqual(result["phase"], "incomplete")
        self.assertEqual(len(snapshot.view("status")), 2)
        self.assertIsNone(result["steps"]["join"]["task"])

    def test_watch_reads_only_and_emits_one_json_report(self):
        import json
        from handlers.campaign import dispatch
        cid = create(self.store, self.plan)
        self.clients["a"].take()
        self.clients["b"].take()
        calls = 0
        output, errors = io.StringIO(), io.StringIO()
        def complete(delay):
            nonlocal calls
            calls += 1
            self.assertEqual(calls, 1)
            with self.store.transaction() as db:
                db.execute("UPDATE tasks SET updated=0")
            self.store.reconcile()

        with patch("handlers.campaign.Fleet", return_value=Fleet(self.store.root, readonly=True)), patch(
            "handlers.campaign.time.sleep", side_effect=complete
        ), patch("sys.stdout", output), patch("sys.stderr", errors):
            self.assertEqual(dispatch(["watch", cid, "--json"]), 3)
        self.assertEqual(json.loads(output.getvalue())["phase"], "incomplete")
        self.assertEqual(errors.getvalue(), "")

    def test_join_after_restart(self):
        cid = create(self.store, self.plan)
        self.finish("a", self.clients["a"].take()["task"])
        self.assertEqual(self.clients["a"].take()["state"], "idle")
        self.finish("b", self.clients["b"].take()["task"])
        fresh = Fleet(self.store.root)
        for _ in range(3):
            inspect_campaign(fresh, cid)
        self.assertEqual(len(fresh.view("status")), 3)
        self.finish("a", self.clients["a"].take()["task"])
        result = inspect_campaign(fresh, cid)
        self.assertEqual(result["phase"], "passed")
        self.assertEqual(result["timeline"][-1]["action"], "passed")

    def test_pause_resume_and_partial(self):
        cid = create(self.store, self.plan)
        task = self.clients["a"].take()["task"]
        inspect_campaign(self.store, cid, "pause")
        self.assertEqual(self.clients["b"].take()["state"], "idle")
        self.finish("a", task, "needs_verification")
        inspect_campaign(self.store, cid, "resume")
        self.finish("b", self.clients["b"].take()["task"])
        report = inspect_campaign(self.store, cid)
        self.assertEqual(report["phase"], "partial")
        self.assertEqual(report["steps"]["join"]["decision"], "skipped")

    def test_cancel(self):
        cid = create(self.store, self.plan)
        task = self.clients["a"].take()["task"]
        report = inspect_campaign(self.store, cid, "cancel")
        self.assertEqual(report["phase"], "cancelling")
        self.assertEqual(self.clients["b"].take()["state"], "idle")
        self.finish("a", task, "cancelled")
        self.assertEqual(inspect_campaign(self.store, cid)["phase"], "cancelled")

    def test_late_result_does_not_restart(self):
        cid = create(self.store, self.plan)
        task = self.clients["a"].take()["task"]
        with self.store.transaction() as db:
            db.execute("UPDATE tasks SET updated=0 WHERE id=?", (task["task_id"],))
        inspect_campaign(self.store, cid)
        self.finish("a", task)
        self.finish("b", self.clients["b"].take()["task"])
        report = inspect_campaign(self.store, cid)
        self.assertEqual(report["phase"], "incomplete")
        self.assertEqual(report["steps"]["left"]["latest_state"], "passed")
        self.assertEqual(len(self.store.view("status")), 2)

    def observation(self):
        session = Observation(self.root, str(uuid4()))
        session.initialize(300)
        (session.folder / "rule.yaml").write_text("fixture")
        session.seal()
        session.update("running")
        return session

    def test_select_and_detach(self):
        session = self.observation()
        self.assertEqual(select_session(self.root, "stop").id, session.id)
        self.observation()
        with self.assertRaises(ValueError):
            select_session(self.root, "stop", interactive=False)
        with patch(
            "handlers.manual_sessions.time.sleep",
            side_effect=lambda _: session.request("detach"),
        ), patch("sys.stdout", io.StringIO()):
            self.assertEqual(monitor(session, False), 0)
        self.assertEqual(session.status()["requested"], "running")

    def test_recovery(self):
        session = self.observation()
        (session.folder / "rule.yaml").write_text("fixture")
        with self.assertRaises(ValueError):
            session.recover()
        session.update("error")
        session.recover()
        self.assertEqual(session.status()["phase"], "starting")
        self.assertEqual(session.status()["history"][-1]["action"], "recovery")

    def test_detach_and_interrupt_are_distinct(self):
        session = self.observation()
        for key, code, label in (("d", 0, "DETACHED"), (KeyboardInterrupt, 130, "INTERRUPTED")):
            with patch("sys.platform", "win32"), patch("sys.stdin.isatty", return_value=True), patch(
                "sys.stdout", io.StringIO()
            ) as output, patch("handlers.manual_sessions.next_key", side_effect=[key]):
                self.assertEqual(monitor(session, True), code)
                self.assertIn("[" + label + "]", output.getvalue())
                self.assertIn("session status" if code else "session attach", output.getvalue())
                self.assertEqual(session.status()["requested"], "running")

    def test_repeat_key(self):
        session = self.observation()
        with patch("sys.platform", "win32"), patch("sys.stdin.isatty", return_value=True), patch(
            "sys.stdout", io.StringIO()
        ), patch("handlers.manual_sessions.next_key", side_effect=["p", "p", "d"]), patch.object(
            session, "request"
        ) as request:
            self.assertEqual(monitor(session, True), 0)
            request.assert_called_once_with("pause")

    def test_interactive_keys(self):
        session = self.observation()

        def tick(_):
            state = session.status(False)
            if state["requested"] == "paused":
                session.update("paused")
            elif state["requested"] == "running":
                session.update("running")
            else:
                session.update("completed")

        with patch("sys.platform", "win32"), patch(
            "sys.stdin.isatty", return_value=True
        ), patch("sys.stdout", io.StringIO()), patch(
            "handlers.manual_sessions.next_key", side_effect=["p", "r", "d"]
        ), patch(
            "handlers.manual_sessions.time.sleep", side_effect=tick
        ):
            self.assertEqual(monitor(session, True), 0)
        self.assertEqual(session.status()["phase"], "running")
        with patch("sys.platform", "win32"), patch(
            "sys.stdin.isatty", return_value=True
        ), patch("sys.stdout", io.StringIO()), patch(
            "handlers.manual_sessions.next_key", return_value="\r"
        ), patch(
            "handlers.manual_sessions.time.sleep", side_effect=tick
        ):
            self.assertEqual(monitor(session, True), 0)
        self.assertEqual(session.status()["phase"], "completed")

    def test_rollover(self):
        session = self.observation()
        session.update("starting")
        checkpoints = io.StringIO()
        reasons = iter(["rotate", "stop"])

        def entry(observation):
            observation.checkpoint(checkpoints, "{}", 5000)
            self.assertTrue(observation.rotate)
            reason = next(reasons)
            with patch("handlers.manual_sessions.segment_record", return_value={}):
                observation.segment(self.root, self.root / "report", reason)
            return reason

        session.run(entry)
        self.assertEqual(session.status()["events"], 10000)
        self.assertEqual(checkpoints.getvalue(), "{}\n{}\n")


if __name__ == "__main__":
    unittest.main()
