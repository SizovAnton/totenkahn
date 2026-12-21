"""Access checks use temporary stores, never provision an OS policy."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from handlers import access, campaign, fleet_cli
from handlers.fleet import Fleet


class AccessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.user = access.principal()
        self.worker = "sid:S-1-5-21-55555" if os.name == "nt" else "uid:55555"
        if self.worker == self.user:
            self.worker = self.worker[:-1] + "6"
        self.entry: dict = dict(
            role="operator",
            read_only=False,
            groups=["east"],
            permissions=["tasks", "inventory", "campaign", "reports"],
        )
        self.policy: dict = dict(
            version=1,
            mode="combined",
            home=str(self.root),
            groups={"east": ["alpha"], "west": ["beta"]},
            users={self.user: self.entry},
            executors={"alpha": self.worker},
        )
        for mock in (
            patch.dict(os.environ, TOTENKAHN_HOME=str(self.root)),
            patch(
                "handlers.access.machine_policy",
                side_effect=lambda: json.dumps(self.policy),
            ),
        ):
            mock.start()
            self.addCleanup(mock.stop)

    def store(self):
        store = Fleet(self.root / "controller")
        for node in ("alpha", "beta"):
            key = self.root / node
            key.write_bytes(node[0].encode() * 32)
            key.chmod(0o600)
            store.register(node, node[0] * 64, key)
        return store

    def test_controller_rechecks_machine_policy_before_maintenance(self):
        from handlers.fleet_transport import Controller
        from unittest.mock import Mock

        server = Mock(next_check=0)
        server.authorize = lambda: access.current().fleet("serve")
        self.policy["users"][self.user] = {"role": "administrator"}
        Controller.service_actions(server)
        server.store.reconcile.assert_called_once()
        server.next_check = 0
        self.policy["users"][self.user] = self.entry
        with self.assertRaises(PermissionError):
            Controller.service_actions(server)
        server.store.reconcile.assert_called_once()

    def test_watch_filters_and_rechecks_access(self):
        import io
        store = self.store()
        saved = store.path.read_bytes()
        output = io.StringIO()
        def remove_group(delay):
            self.entry["groups"] = []

        with patch("sys.stdout", output), patch("handlers.fleet_cli.time.sleep", side_effect=remove_group):
            self.assertRaises(
                PermissionError, fleet_cli.dispatch, self.root,
                ["inventory", "--watch", "--node", "alpha", "--json"]
            )
        self.assertEqual(len(output.getvalue().splitlines()), 1)
        records = json.loads(output.getvalue())["inventory"]
        self.assertEqual([row["node"] for row in records], ["alpha"])
        self.assertEqual(saved, store.path.read_bytes())

    def test_watch_status_redirected_json_lines(self):
        import io
        store = self.store()
        store.submit(["alpha","beta"], "verify","local", 60)
        output = io.StringIO()
        with patch("sys.stdout", output), patch("handlers.fleet_cli.time.sleep", side_effect=[None, KeyboardInterrupt]):
            self.assertEqual(fleet_cli.dispatch(self.root, ["status","--watch"]), 130)
        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertEqual([row["node"] for row in json.loads(line)["status"]], ["alpha"])

    def test_default_is_local(self):
        with patch("handlers.access.machine_policy", return_value=None):
            rights = access.current()
            self.assertEqual(rights.mode, "standalone")
            for permission in ("manual", "auto", "dump", "replay"):
                rights.require(permission, write=True)
            for action in ("register", "serve", "poll", "probe", "revoke"):
                self.assertRaises(PermissionError, rights.fleet, action, "alpha")
            self.assertRaises(PermissionError, campaign.dispatch, ["list"])
            self.assertFalse((self.root / "controller").exists())

    def test_strict_schema(self):
        raw = json.dumps(self.policy)
        self.assertRaises(
            ValueError, access.parse_policy, '{"version":1,' + raw[1:], self.user
        )
        for changes in (
            dict(version=True),
            dict(mode="lab"),
            dict(home="relative"),
            dict(executors={"alpha": self.user}),
            dict(override=True),
        ):
            with self.subTest(changes=changes):
                self.assertRaises(
                    ValueError,
                    access.parse_policy,
                    json.dumps(dict(self.policy, **changes)),
                    self.user,
                )
        for field, value in (
            ("role", "auditor"),
            ("groups", ["missing"]),
            ("permissions", ["admin"]),
            ("read_only", "false"),
        ):
            with patch.dict(self.entry, {field: value}):
                self.assertRaises(ValueError, access.current)

    def test_bound_identity_and_modes(self):
        machine = access.parse_policy(json.dumps(self.policy), self.worker)
        machine.fleet("poll", "alpha")
        for action in ("approve", "register", "revoke", "serve", "rotate", "audit"):
            self.assertRaises(PermissionError, machine.fleet, action, "alpha")
            self.assertRaises(PermissionError, access.current().fleet, action, "alpha")
        self.assertRaises(PermissionError, machine.fleet, "probe", "beta")
        self.assertRaises(PermissionError, machine.require, "reports")
        self.policy["users"][self.user] = {"role": "administrator"}
        admin = access.current()
        admin.fleet("approve", "alpha")
        admin.fleet("revoke", "beta")
        self.assertRaises(PermissionError, admin.fleet, "poll", "alpha")
        with patch.dict(os.environ, TOTENKAHN_HOME=str(self.root / "elsewhere")):
            self.assertRaises(PermissionError, admin.fleet, "serve")
        self.policy.update(mode="controller", executors={})
        self.assertRaises(PermissionError, access.current().fleet, "approve", "alpha")
        self.policy.update(mode="executor", groups={}, executors={"alpha": self.worker})
        self.assertRaises(PermissionError, access.current().fleet, "register", "alpha")

    def test_scope_and_audit(self):
        store = self.store()
        with patch("handlers.fleet_cli.emit_result") as emit:
            fleet_cli.dispatch(self.root, ["inventory"])
            self.assertEqual(
                [r["node"] for r in emit.call_args.args[0]["inventory"]], ["alpha"]
            )
            args = ["submit", "verify", "--profile", "local", "--node", "alpha"]
            self.assertRaises(
                PermissionError,
                fleet_cli.dispatch,
                self.root,
                args + ["--node", "beta"],
            )
            self.assertEqual(store.view("status"), [])
            fleet_cli.dispatch(self.root, args)
            self.assertEqual(store.view("audit")[0]["actor"], self.user)
            task = store.submit(["beta"], "verify", "local", 60)[0]
            self.assertRaises(
                PermissionError,
                fleet_cli.dispatch,
                self.root,
                ["cancel", task["task_id"]],
            )
            fleet_cli.dispatch(self.root, ["status"])
            self.assertEqual(
                [r["node"] for r in emit.call_args.args[0]["status"]], ["alpha"]
            )
            self.entry["read_only"] = True
            self.assertRaises(PermissionError, fleet_cli.dispatch, self.root, args)

    def test_whole_campaign_including_dependencies(self):
        store = self.store()
        plan = {
            "steps": [
                dict(id="first", node="alpha", profile="local", operation="verify"),
                dict(
                    id="join",
                    node="beta",
                    profile="local",
                    operation="verify",
                    after=["first"],
                ),
            ]
        }
        path = self.root / "candidate.json"
        path.write_text(json.dumps(plan))
        for action in ("start", "validate"):
            self.assertRaises(PermissionError, campaign.dispatch, [action, str(path)])
        self.assertEqual(store.view("status"), [])
        cid = campaign.create(store, plan)
        for action in ("pause", "status", "cancel", "rerun", "verify"):
            self.assertRaises(PermissionError, campaign.dispatch, [action, cid])
        with patch("handlers.campaign.emit_result") as emit:
            campaign.dispatch(["list"])
            self.assertEqual(emit.call_args.args[0]["campaigns"], [])
            self.entry["groups"].append("west")
            self.entry["read_only"] = True
            campaign.dispatch(["status", cid])
            self.assertEqual(emit.call_args.args[0]["phase"], "running")
            self.assertRaises(PermissionError, campaign.dispatch, ["pause", cid])

    def test_readonly_and_export(self):
        from handlers.manual_sessions import dispatch
        from handlers.dump_cli import dispatch as dump
        from handlers.delivery_cli import main

        self.entry.update(
            read_only=True, permissions=["dump", "manual", "reports", "export"]
        )
        self.assertRaises(PermissionError, dispatch, ["stop", "id"], None)
        self.assertRaises(
            PermissionError, dispatch, ["report", "id", "--out", "file"], None
        )
        self.assertRaises(PermissionError, dump, self.root, ["dump", "import", "file"])
        self.assertRaises(
            PermissionError, main, ["test", "--root", "dir", "--release", "a" * 64]
        )
        self.assertFalse(list(self.root.iterdir()))

    def test_no_unknown_principal(self):
        self.policy["users"].clear()
        self.assertRaises(PermissionError, access.current().require, "reports")
        self.assertRaises(PermissionError, access.current().fleet, "inventory")

    def test_legacy_and_compact_cli_deny_before_collection(self):
        import main

        for command in (
            ["--manual", "--rule", "fake.yaml"],
            ["--auto", "--rule", "fake.yaml"],
            ["--session", "missing", "--rule", "fake.yaml"],
            ["manual", "--rule", "fake.yaml"],
            ["test", "manual", "--rule", "fake.yaml"],
            ["session", "_worker", "unknown"],
        ):
            with self.subTest(command=command), patch(
                "sys.argv", ["totenkahn", *command]
            ), patch("main.show_startup_banner"):
                self.assertRaises(PermissionError, main.main)

    def test_separate_export_and_ci(self):
        from handlers.ci import dispatch as ci
        from handlers.manual_sessions import dispatch

        self.assertRaises(
            PermissionError, dispatch, ["report", "id", "--output", "file"], None
        )
        self.entry["permissions"].extend(["analysis", "export"])
        self.policy.update(mode="standalone", home=None, groups={}, executors={})
        self.entry["groups"] = []
        self.assertRaises(
            PermissionError,
            ci,
            ["ci", "--campaign", "id", "--config", "config", "--output-dir", "result"],
        )

    def test_access_example_does_not_change_effective_policy(self):
        with patch("builtins.print") as output:
            access.dispatch(["example", "--json"])
            path = self.root / "example.json"
            path.write_text(output.call_args.args[0], encoding="utf-8")
            access.dispatch(["validate", str(path)])
            self.assertTrue(json.loads(output.call_args.args[0])["candidate"])
            self.assertEqual(access.current().mode, "combined")

    def test_read_only_store_does_not_expire_tasks(self):
        store = self.store()
        store.submit(["alpha"], "verify", "local", 60)
        before = store.path.read_bytes()
        with patch("handlers.fleet.time.time", return_value=9999999999), patch(
            "handlers.fleet_cli.emit_result"
        ):
            fleet_cli.dispatch(self.root, ["status"])
        self.assertEqual(before, store.path.read_bytes())
