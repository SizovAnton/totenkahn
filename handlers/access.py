"""Machine policy and OS identities for Totenkahn command entry points."""

import argparse
import csv
import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from handlers.component_inventory import reject_duplicate_keys
from handlers.runtime_paths import data_root

POLICY = Path("/etc/totenkahn/access.json")
KEY = r"SOFTWARE\Totenkahn"
MODES = ("standalone", "controller", "executor", "combined")
PERMISSIONS = frozenset(
    "manual auto replay dump analysis hunt campaign reports export inventory tasks".split()
)


@lru_cache(maxsize=1)
def windows_sid():
    from handlers.host_guard import system_directory

    result = subprocess.run(
        [str(system_directory() / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
        stdout=subprocess.PIPE,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        check=True,
        timeout=10,
    )
    (row,) = csv.reader(result.stdout.decode("ascii", "replace").splitlines())
    if not re.fullmatch(r"S-1-(?:[0-9]+-)+[0-9]+", row[-1]):
        raise PermissionError("Unable to identify the Windows account")
    return "sid:" + row[-1]


def principal():
    return windows_sid() if os.name == "nt" else f"uid:{os.geteuid()}"


def machine_policy():
    if os.name == "nt":
        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                KEY,
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                value, kind = winreg.QueryValueEx(key, "AccessPolicy")
        except FileNotFoundError:
            return None
        if kind != winreg.REG_SZ:
            raise PermissionError("AccessPolicy must be REG_SZ")
        return value

    try:
        for path, kind in ((POLICY.parent, stat.S_ISDIR), (POLICY, stat.S_ISREG)):
            info = path.lstat()
            if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise PermissionError("Unsafe machine access policy ownership or mode")
    except FileNotFoundError:
        return None
    return POLICY.read_text(encoding="utf-8")


@dataclass(frozen=True)
class Access:
    mode: str
    identity: str
    role: str
    readonly: bool = True
    permissions: frozenset = frozenset()
    nodes: frozenset = frozenset()
    bindings: frozenset = frozenset()
    home: Path | None = None

    def require(self, permission, *, write=False):
        if self.role == "administrator":
            return
        if (
            self.role != "operator"
            or permission not in self.permissions
            or (write and self.readonly)
        ):
            raise PermissionError(f"Access denied for {self.identity}: {permission}")

    def includes(self, nodes):
        return self.role == "administrator" or (
            self.role == "operator" and self.nodes.issuperset(nodes)
        )

    def targets(self, nodes):
        if not self.includes(nodes):
            raise PermissionError("Target outside authorized executor groups")

    def network(self, side):
        if self.mode not in (side, "combined"):
            raise PermissionError(f"{side} unavailable in {self.mode} mode")
        if self.home != data_root():
            raise PermissionError("Data directory differs from the machine policy")

    def fleet(self, action, node=None):
        if action == "certificate":
            self.require("inventory")
        elif action in ("poll", "probe", "_check", "approve"):
            self.network("executor")
            if action == "approve":
                self.require("admin")
            elif self.role != "executor":
                raise PermissionError("Requires the bound executor account")
            if node not in self.bindings:
                raise PermissionError("Executor identity is not bound to this node")
        else:
            self.network("controller")
            if action in ("inventory", "status"):
                self.require("inventory" if action == "inventory" else "tasks")
            elif action in ("submit", "cancel"):
                self.require("tasks", write=True)
                if action == "submit":
                    self.targets(node)
            else:
                self.require("admin")

    def campaign(self, action):
        self.network("controller")
        self.require(
            "campaign",
            write=action
            not in {
                "validate",
                "list",
                "status",
                "watch",
                "wait",
                "verify",
                "report",
                "ci",
            },
        )
        if action in ("report", "ci"):
            self.require("export", write=True)


def valid(condition):
    if not condition:
        raise ValueError("Invalid access policy. See access example --json")


def names(values):
    valid(isinstance(values, list) and all(isinstance(v, str) for v in values))
    valid(len(values) == len(set(values)))
    return frozenset(values)


def parse_policy(raw, identity):
    from handlers.fleet import token

    obj = json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    valid(
        isinstance(obj, dict)
        and set(obj) == {"version", "mode", "home", "users", "groups", "executors"}
    )
    mode, home = obj["mode"], obj["home"]
    valid(type(obj["version"]) is int and obj["version"] == 1 and mode in MODES)
    if mode == "standalone":
        valid(home is None)
    else:
        valid(
            isinstance(home, str)
            and Path(home).is_absolute()
            and ".." not in Path(home).parts
        )
    users, groups, machines = obj["users"], obj["groups"], obj["executors"]
    valid(all(isinstance(x, dict) for x in (users, groups, machines)))
    valid(bool(machines) == (mode in ("executor", "combined")))
    valid(not groups or mode in ("controller", "combined"))
    pattern = (
        r"sid:S-1-(?:[0-9]+-)+[0-9]+" if os.name == "nt" else r"uid:(?:0|[1-9][0-9]*)"
    )
    for account in [*users, *machines.values()]:
        valid(isinstance(account, str) and re.fullmatch(pattern, account))
    for group, members in groups.items():
        token(group)
        for node in names(members):
            token(node)
    for node, account in machines.items():
        token(node)
        valid(account not in users)
    bindings = frozenset(n for n, owner in machines.items() if owner == identity)
    role = "executor" if bindings else "unassigned"
    permissions = nodes = frozenset()
    readonly = True
    for account, entry in users.items():
        valid(isinstance(entry, dict))
        if entry.get("role") == "administrator":
            valid(set(entry) == {"role"})
            if account == identity:
                role, readonly = "administrator", False
            continue
        valid(set(entry) == {"role", "read_only", "permissions", "groups"})
        valid(entry["role"] == "operator" and type(entry["read_only"]) is bool)
        rights = names(entry["permissions"])
        assigned = names(entry["groups"])
        valid(rights <= PERMISSIONS and assigned <= groups.keys())
        if account == identity:
            role, readonly, permissions = "operator", entry["read_only"], rights
            nodes = frozenset(n for group in assigned for n in groups[group])
    if role == "administrator":
        bindings = frozenset(machines)
    return Access(
        mode,
        identity,
        role,
        readonly,
        permissions,
        nodes,
        bindings,
        Path(home) if home else None,
    )


def current():
    raw = machine_policy()
    identity = principal()
    if raw is None:
        return Access("standalone", identity, "administrator", False)
    return parse_policy(raw, identity)


def dispatch(argv):
    cli = argparse.ArgumentParser(
        prog="totenkahn access",
        description="Inspect effective rights or validate a candidate without installing it. "
        "Modes: standalone, controller, executor, combined. "
        "Provision via root-owned /etc/totenkahn/access.json or "
        r"HKLM\SOFTWARE\Totenkahn AccessPolicy (64-bit REG_SZ).",
    )
    cli.add_argument("action", choices=["show", "validate", "example"])
    cli.add_argument("file", type=Path, nargs="?")
    cli.add_argument("--json", action="store_true")
    args = cli.parse_args(argv)
    if (args.action == "validate") != bool(args.file):
        cli.error("Only validate requires a candidate file")
    if args.action == "example":
        result = dict(
            version=1,
            mode="standalone",
            home=None,
            groups={},
            executors={},
            users={
                principal(): dict(
                    role="operator",
                    read_only=True,
                    permissions=["reports", "dump"],
                    groups=[],
                )
            },
        )
    else:
        policy = (
            parse_policy(args.file.read_text(encoding="utf-8-sig"), principal())
            if args.file
            else current()
        )
        result = dict(
            mode=policy.mode,
            identity=policy.identity,
            role=policy.role,
            read_only=policy.readonly,
            permissions=sorted(
                PERMISSIONS if policy.role == "administrator" else policy.permissions
            ),
            targets="all" if policy.role == "administrator" else sorted(policy.nodes),
            executor_bindings=sorted(policy.bindings),
            candidate=bool(args.file),
        )
    print(json.dumps(result, indent=2))
    return 0


READ_ACTIONS = {
    "dump": "preview list profiles selections summary search show verify issues explain",
    "session": "list status watch report",
    "case": "list show status verify",
    "finding": "list show verify-bundle",
    "rule": "inspect support audit",
    "scenario": "inspect",
    "hunt": "list show scope",
}


def local(command, args):
    """Authorize parsed arguments, including abbreviated output options."""
    access = current()
    action = args.action
    if command == "session":
        permission = (
            "reports" if action in READ_ACTIONS["session"].split() else "manual"
        )
    elif command == "dump":
        permission = "analysis" if action in ("analyze", "explain") else "dump"
    elif command == "hunt":
        permission = "hunt"
    else:
        permission = "analysis"
    access.require(
        permission, write=action not in READ_ACTIONS.get(command, "").split()
    )
    if (
        getattr(args, "output_dir", None)
        or getattr(args, "output", None)
        or action == "export"
    ):
        access.require("export", write=True)
