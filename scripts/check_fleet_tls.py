"""Loopback acceptance with ephemeral credentials. No host telemetry or live tests."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import secrets
import ssl

import subprocess
import sys
import tempfile
from threading import Thread
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from handlers.evidence import import_dump
from handlers.fleet import Fleet
from handlers.fleet_certificates import inspect_certificate
from handlers.fleet_transport import Client, Controller, fingerprint, context
from handlers.fleet_worker import approve, poll, task_path, inventory
from handlers.offline_acceptance import fixture_files


def credentials(folder):
    def generate(*args):
        subprocess.run(
            ["openssl", *args], cwd=folder, check=True, timeout=30, capture_output=True
        )

    generate(
        "req",
        "-new",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=TemporaryTestCA",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    )
    for serial, name in enumerate(("localhost", "alpha", "beta", "replacement"), 1):
        generate(
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=" + name,
            "-keyout",
            name + ".key",
            "-out",
            name + ".csr",
        )
        flags = (
            "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth"
            if name == "localhost"
            else "extendedKeyUsage=clientAuth"
        )
        (folder / "ext").write_text(
            flags
            + "\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nbasicConstraints=critical,CA:FALSE\n"
        )
        generate(
            "x509",
            "-req",
            "-days",
            "1",
            "-in",
            name + ".csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            str(serial),
            "-extfile",
            "ext",
            "-out",
            name + ".pem",
        )


def run(folder):
    credentials(folder)
    fixtures = folder / "fixtures"
    fixture_files(fixtures)
    dataset = folder / "data"
    import_dump(ROOT, fixtures / "events.jsonl", dataset, profile="generic-v1")
    store = Fleet(folder / "controller")

    def tls(name):
        return context(
            name == "localhost",
            folder / "ca.pem",
            folder / (name + ".pem"),
            folder / (name + ".key"),
        )

    nodes = ["alpha", "beta"]
    with Controller(("127.0.0.1", 0), tls("localhost"), store) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            clients = []
            for name in nodes:
                pairing = folder / (name + ".pair")
                pairing.write_bytes(secrets.token_bytes(32))
                pairing.chmod(0o600)
                cert = inspect_certificate(folder / (name + ".pem"), required=True)
                store.register(name, cert["fingerprint"], pairing, cert)
                approve(
                    name,
                    "local",
                    dataset,
                    fixtures / "baseline.yaml",
                    fixtures / "mapping.json",
                )
                clients.append(
                    Client(
                        "localhost",
                        server.server_port,
                        tls(name),
                        name,
                        pairing.read_bytes(),
                        fingerprint(folder / "localhost.pem"),
                    )
                )
            tasks = store.submit(nodes, "analyze", "local", 1800)
            for host in ("localhost", "127.0.0.1", "wrong.invalid"):
                routed = Client(
                    host,
                    server.server_port,
                    tls("alpha"),
                    "alpha",
                    clients[0].key,
                    clients[0].pin,
                    "127.0.0.1",
                )
                try:
                    reply = routed(dict(action="probe"))
                except ssl.SSLCertVerificationError:
                    if host != "wrong.invalid":
                        raise
                else:
                    if host == "wrong.invalid" or reply["state"] != "authenticated":
                        raise RuntimeError("Unexpected hostname validation")
            if any(r["state"] != "queued" for r in store.view("status")):
                raise RuntimeError("Probe accepted work")
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda c: poll(ROOT, c, 60), clients))
            for task, result in zip(tasks, results):
                if task["task_id"] != result["task_id"] or result["counts"] != {
                    "match": 1,
                    "no_match": 1,
                    "insufficient_data": 1,
                }:
                    raise RuntimeError(f"Unexpected result: {result}")
                if not (
                    task_path(task["node"], task["task_id"]) / "analysis/report.json"
                ).exists():
                    raise RuntimeError("Missing isolated evidence")
            if len(store.view("status", tasks[0]["run_id"])) != 2:
                raise RuntimeError("Run did not include both targets")
            store.submit(["beta"], "verify", "local", 3600)
            if (
                poll(ROOT, clients[0], 60)["state"] != "idle"
                or poll(ROOT, clients[1], 60)["status"] != "passed"
            ):
                raise RuntimeError("Unexpected routing or verification")
            for node, client_key, pin in [
                ("beta", clients[1].key, fingerprint(folder / "localhost.pem")),
                ("alpha", clients[0].key, "0" * 64),
            ]:
                rogue = Client(
                    "localhost", server.server_port, tls("alpha"), node, client_key, pin
                )
                try:
                    rogue({"action": "poll", "inventory": inventory(node)})
                except PermissionError:
                    pass
                else:
                    raise RuntimeError("Identity mismatch accepted")
            from handlers.campaign import create, inspect_campaign

            plan: dict = {
                "steps": [
                    dict(id=n, node=n, profile="local", operation="verify")
                    for n in nodes
                ]
            }
            plan["steps"].append(
                dict(
                    id="final",
                    node="alpha",
                    profile="local",
                    operation="verify",
                    after=nodes,
                )
            )
            cid = create(store, plan)
            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(lambda c: poll(ROOT, c, 60), clients))
            poll(ROOT, clients[0], 60)
            campaign = inspect_campaign(store, cid)
            if campaign["phase"] != "passed":
                raise RuntimeError("Campaign failed")
            new_cert = inspect_certificate(folder / "replacement.pem", required=True)
            store.rotate("alpha", fingerprint(folder / "alpha.pem"), new_cert)
            try:
                clients[0]({"action": "probe"})
            except PermissionError:
                pass
            else:
                raise RuntimeError("Retired executor certificate accepted")
            clients[0] = Client(
                "localhost",
                server.server_port,
                tls("replacement"),
                "alpha",
                clients[0].key,
                clients[0].pin,
            )
            if clients[0]({"action": "probe"})["state"] != "authenticated":
                raise RuntimeError("Replacement certificate rejected")
            if inspect_campaign(store, cid)["phase"] != "passed":
                raise RuntimeError("Historical result lost during planned rotation")
            store.revoke("alpha")
            try:
                poll(ROOT, clients[0], 60)
            except PermissionError:
                pass
            else:
                raise RuntimeError("Revoked node accepted")
            return dict(
                status="passed",
                scope="local HTTPS with ephemeral certificates and synthetic evidence",
                nodes=nodes,
                campaign=campaign,
                results=results,
                verification="passed",
                revocation="passed",
                rotation="passed",
                dns_and_ip="passed",
                wrong_host="denied",
                probe_preserves_queue="passed",
                cross_node="denied",
            )
        finally:
            server.shutdown()
            thread.join(10)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp, patch.dict(
        os.environ, TOTENKAHN_HOME=str(Path(temp) / "app")
    ):
        print(json.dumps(run(Path(temp)), indent=2))
