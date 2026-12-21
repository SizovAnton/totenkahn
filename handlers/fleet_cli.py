from http.client import HTTPException
import os
from pathlib import Path
import secrets
import sys
import time

from handlers.cli_help import HelpfulParser
from handlers.cli_result import emit_result
from handlers.fleet import Fleet, secret, token
from handlers.fleet_transport import Client, Controller, context, fingerprint, transient
from handlers.fleet_certificates import DEFAULT_WARNING, inspect_certificate
from handlers.fleet_worker import approve, check, poll
from handlers.installation import plain_path
from handlers.runtime_paths import data_root
from handlers.workload import seconds


def parser():
    cli = HelpfulParser(
        prog="totenkahn fleet",
        description="Lab evidence checks only. Controller: register, serve, submit, status, cancel, revoke. Executor: approve a local dataset and poll. Use a dedicated CA and a unique pairing key for each node.",
    )
    subs = cli.add_subparsers(dest="action", required=True)
    inspect = subs.add_parser(
        "certificate",
        help="Inspect one public PEM file, dates and DNS/IP names. Chain trust is checked on connection.",
    )
    inspect.add_argument("--certificate", type=Path, required=True)
    rotate = subs.add_parser(
        "rotate",
        help="Replace an idle executor certificate. Keep its pairing key. Revoked identities cannot rotate.",
    )
    rotate.add_argument("node", type=token)
    rotate.add_argument(
        "--current-sha256",
        required=True,
        help="Current fingerprint from fleet inventory",
    )
    rotate.add_argument(
        "--certificate", type=Path, required=True, help="New reviewed executor PEM"
    )
    register = subs.add_parser(
        "register",
        help="Pin one executor certificate and create a private pairing file. Transfer the file securely to that executor only.",
    )
    register.add_argument("node", type=token)
    register.add_argument(
        "--certificate", type=Path, required=True, help="Single client PEM certificate"
    )
    register.add_argument(
        "--pairing",
        type=Path,
        required=True,
        help="New file in a protected directory outside the repository",
    )
    subs.add_parser(
        "campaign", help="Orchestrate named evidence checks. See fleet campaign --help"
    )
    subs.add_parser("inventory", help="Registered nodes and last reported capabilities")
    subs.add_parser("audit", help="Last 500 controller events")
    subs.add_parser(
        "revoke", help="Block future exchanges for this certificate"
    ).add_argument("node", type=token)
    subs.add_parser(
        "cancel", help="Cancel a queued task or request cancellation at next heartbeat"
    ).add_argument("task_id")
    subs.add_parser("status", help="List results by run").add_argument("--run")
    submit = subs.add_parser("submit", help="Queue a new run for one or more hosts")
    submit.add_argument("operation", choices=["verify", "analyze"])
    submit.add_argument(
        "--node",
        type=token,
        required=True,
        action="append",
        help="Repeat for each target",
    )
    submit.add_argument(
        "--profile",
        type=token,
        required=True,
        help="Local evidence profile name, never a path",
    )
    submit.add_argument(
        "--ttl",
        type=seconds,
        default=1800,
        help="Acceptance window only, e.g. 30m (default), 1h, 2h",
    )
    approve_parser = subs.add_parser(
        "approve", help="Locally pin a dataset and optionally one reviewed Sigma rule"
    )
    approve_parser.add_argument("node", type=token)
    approve_parser.add_argument("--profile", type=token, required=True)
    approve_parser.add_argument("--dataset", type=Path, required=True)
    approve_parser.add_argument("--rule", type=Path)
    approve_parser.add_argument("--mapping", type=Path)
    serve = subs.add_parser("serve", help="HTTPS controller, loopback by default")
    serve.add_argument("--bind", default="127.0.0.1")
    agent = subs.add_parser(
        "poll", help="Make one outbound exchange or keep polling with --watch"
    )
    probe = subs.add_parser("probe", help="Test TLS and pairing without accepting work")
    for client in (agent, probe):
        client.add_argument("node", type=token)
        client.add_argument(
            "--host", required=True, help="DNS name or IP in the server certificate SAN"
        )
        client.add_argument(
            "--connect-ip",
            help="Optional routing IP. TLS still checks --host and the certificate fingerprint.",
        )
        client.add_argument(
            "--server-cert",
            required=True,
            type=Path,
            help="Pinned server PEM certificate",
        )
        client.add_argument("--pairing", required=True, type=Path)
    agent.add_argument("--watch", action="store_true")
    for name in ("inventory", "status"):
        view = subs.choices[name]
        view.add_argument("--watch", action="store_true",
                          help="Refresh every 2s until Ctrl+C. Redirect or use --json for JSON Lines.")
        view.add_argument("--node", type=token, help="Show one authorized executor")
    agent.add_argument(
        "--timeout",
        type=seconds,
        default=3600,
        help="Local worker time budget, default 1h, independent of TTL",
    )
    for item in (serve, agent, probe):
        item.add_argument("--port", default=9443, type=int)
        item.add_argument("--ca", required=True, type=Path)
        item.add_argument("--cert", required=True, type=Path)
        item.add_argument("--key", required=True, type=Path)
    for name in ("inventory", "certificate", "register", "rotate"):
        subs.choices[name].add_argument(
            "--warn-before",
            type=seconds,
            help="Certificate expiry warning window, e.g. 6h or 7d. Overrides TOTENKAHN_CERT_WARN_BEFORE (default 30d).",
        )
    for child in subs.choices.values():
        child.add_argument("--json", action="store_true")
    return cli


def watch_fleet(args, warning):
    from displaying.fleet_view import monitor
    from handlers.access import current

    try:
        with monitor("Fleet / " + args.action, args.json) as refresh:
            while True:
                rights = current()
                rights.fleet(args.action)
                if args.node:
                    rights.targets([args.node])
                store = Fleet(data_root() / "controller", readonly=True)
                records = store.view(args.action, getattr(args, "run", None),
                                     warn_before=warning, rights=rights)
                refresh({args.action: scoped(records, rights, args.node)})
                time.sleep(2)
    except KeyboardInterrupt:
        return 130


def scoped(records, rights, node):
    return [row for row in records if (not node or row["node"] == node)
            and rights.includes([row["node"]])]


def dispatch(project, argv):
    from handlers.access import current

    if argv[:1] == ["campaign"]:
        from handlers.campaign import dispatch as campaign

        return campaign(argv[1:])
    if argv and argv[0] in ("serve", "poll", "probe", "_check"):
        from handlers.host_guard import require_member_or_standalone

        require_member_or_standalone("Network evidence service")
    if len(argv) == 3 and argv[0] == "_check":
        rights = current()
        # The offline regression suite uses this isolated local worker without a listener.
        if rights.mode == "standalone":
            rights.require("admin")
        else:
            rights.fleet("_check", argv[1])
        return check(project, argv[1], argv[2])
    args = parser().parse_args(argv)
    action = args.action
    from displaying.fleet_view import announce

    if action in ("poll", "probe", "approve"):
        announce("EXECUTOR", args.node, args.json)
    rights = current()
    rights.fleet(action, getattr(args, "node", None))
    if hasattr(args, "port") and not 1 <= args.port <= 65535:
        raise ValueError("Port must be 1..65535")
    warning = DEFAULT_WARNING
    if hasattr(args, "warn_before"):
        warning = args.warn_before or seconds(
            os.environ.get("TOTENKAHN_CERT_WARN_BEFORE", DEFAULT_WARNING)
        )
    if action in ("inventory", "status"):
        if args.node:
            rights.targets([args.node])
        if args.watch:
            return watch_fleet(args, warning)
    if action == "certificate":
        result = inspect_certificate(args.certificate, warn_before=warning)
        result["status"] = (
            "passed"
            if result["validity"] == "valid"
            else "needs_verification" if result["validity"] == "expiring" else "failed"
        )
        emit_result(result, "Fleet / certificate", json_output=args.json)
        return {"passed": 0, "needs_verification": 3, "failed": 2}[result["status"]]
    if action == "approve":
        result = approve(args.node, args.profile, args.dataset, args.rule, args.mapping)
    elif action in ("poll", "probe"):
        client = Client(
            args.host,
            args.port,
            context(False, args.ca, args.cert, args.key),
            args.node,
            secret(args.pairing),
            fingerprint(args.server_cert),
            args.connect_ip,
        )
        if action == "probe":
            response = client({"action": "probe"})
            if (
                response.get("state") != "authenticated"
                or response.get("node") != args.node
            ):
                raise PermissionError("Unexpected probe response")
            emit_result(
                dict(
                    status="passed",
                    node=args.node,
                    host=args.host,
                    server_sha256=client.pin,
                    scope="TLS and pairing only. No task requested.",
                ),
                "Executor / " + args.node,
                json_output=args.json,
            )
            return 0
        delay = 1
        last_state = None
        while True:
            try:
                current().fleet("poll", args.node)
                reply = poll(project, client, args.timeout)
                if delay > 1:
                    print(f"[{args.node}] Controller connection restored.", file=sys.stderr, flush=True)
                delay = 1
                state = reply.get("state")
                if not args.watch or state not in ("idle", "busy") or (
                    state != last_state and not args.json and sys.stdout.isatty()
                ):
                    emit_result(reply, "Executor / " + args.node, json_output=args.json)
                last_state = state
                if not args.watch:
                    return 0 if reply.get("status", "passed") == "passed" else 3
            except PermissionError:
                raise
            except (OSError, HTTPException) as error:
                if not args.watch or not transient(error):
                    raise
                print(
                    f"[{args.node}] Connection interrupted: {type(error).__name__}. Retrying in {delay}s.",
                    file=sys.stderr,
                    flush=True,
                )
                time.sleep(delay)
                delay = min(30, delay * 2)
                continue
            time.sleep(5)
    else:
        store = Fleet(
            data_root() / "controller",
            readonly=rights.role != "administrator" and action in ("inventory", "status"),
        )
        if action == "serve":
            with Controller(
                (args.bind, args.port),
                context(True, args.ca, args.cert, args.key),
                store,
                authorize=lambda: current().fleet("serve"),
            ) as server:
                print(
                    f"[CONTROLLER] Listening on {args.bind}:{args.port}",
                    file=sys.stderr, flush=True,
                )
                server.serve_forever()
            return 0
        if action == "rotate":
            cert = inspect_certificate(
                args.certificate, warn_before=warning, required=True
            )
            store.rotate(args.node, args.current_sha256, cert)
            result = dict(node=args.node, previous=args.current_sha256, **cert)
        elif action == "register":
            path = plain_path(args.pairing)
            cert = inspect_certificate(
                args.certificate, warn_before=warning, required=True
            )
            pin = cert["fingerprint"]
            with os.fdopen(
                os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
            ) as stream:
                stream.write(secrets.token_bytes(32))
                stream.flush()
                os.fsync(stream.fileno())
                created = os.fstat(stream.fileno())
            try:
                store.register(args.node, pin, path, cert)
            except ValueError:
                if os.path.samestat(created, path.lstat()):
                    path.unlink()
                raise
            result = dict(node=args.node, **cert)
        elif action == "submit":
            result = {
                "tasks": store.submit(args.node, args.operation, args.profile, args.ttl)
            }
        elif action == "cancel":
            store.cancel(args.task_id, rights=rights)
            result = {"cancel_requested": args.task_id}
        elif action == "revoke":
            store.revoke(args.node)
            result = {"revoked": args.node}
        else:
            records = store.view(
                action, getattr(args, "run", None), warn_before=warning,
                rights=rights,
            )
            if action in ("inventory", "status"):
                records = scoped(records, rights, args.node)
            result = {action: records}
    emit_result(result, "Fleet / " + action, json_output=args.json)
    return 0
