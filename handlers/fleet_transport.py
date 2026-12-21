import hashlib
import errno
import hmac
from http.client import HTTPSConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from ipaddress import ip_address
from handlers.fleet_certificates import inspect_certificate
import sqlite3
import ssl
import sys
import socket
import threading
import time
from uuid import uuid4

from handlers.fleet import encode, private_key_file, tag
from handlers.component_inventory import reject_duplicate_keys, reject_json_constant

MAX_BYTES = 32768


def transient(error):
    if isinstance(error, (PermissionError, ssl.SSLCertVerificationError)):
        return False
    if isinstance(error, socket.gaierror):
        return error.errno in (socket.EAI_AGAIN, socket.EAI_NONAME)
    return isinstance(
        error, (ConnectionError, TimeoutError, HTTPException, ssl.SSLEOFError)
    ) or getattr(error, "errno", None) in (
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.ENETDOWN,
    )


def decode(raw):
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_json_constant,
    )


def fingerprint(path):
    return inspect_certificate(path, required=True)["fingerprint"]


def context(server, ca, cert, key):
    from handlers.installation import plain_path

    ca, cert = map(plain_path, (ca, cert))
    key, info = private_key_file(key)
    if not ca.is_file() or not cert.is_file():
        raise ValueError("Expected regular CA and certificate files")
    inspect_certificate(cert, required=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    if not server:
        ctx.hostname_checks_common_name = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca))
    ctx.load_cert_chain(str(cert), str(key), password=lambda: b"")
    _, current = private_key_file(key)
    if (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size) != (
        current.st_dev, current.st_ino, current.st_mtime_ns, current.st_size
    ):
        raise PermissionError("TLS key changed while loading")
    return ctx


class ExchangeDenied(PermissionError):
    """Authenticated controller refused the exchange. No automatic retries."""


def database_busy(error):
    return getattr(error, "sqlite_errorcode", 0) & 255 in (
        sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED
    )


class Exchange(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_POST(self):
        try:
            lengths = self.headers.get_all("Content-Length", [])
            if (
                self.path != "/v1/evidence"
                or len(lengths) != 1
                or "Transfer-Encoding" in self.headers
                or not 0 < int(lengths[0]) <= MAX_BYTES
            ):
                raise ValueError("Invalid request")
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError("Truncated request")
            identity = hashlib.sha256(
                getattr(self.connection, "getpeercert")(binary_form=True)
            ).hexdigest()
            result = getattr(self.server, "store").exchange(decode(raw), identity)
            data = encode(result)
            if len(data) > MAX_BYTES:
                raise ValueError("Response too large")
        except sqlite3.OperationalError as exc:
            self.send_error(503 if database_busy(exc) else 500, "Controller storage unavailable")
            return
        except Exception:
            self.send_error(403, "Request rejected")
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Controller(ThreadingHTTPServer):
    def __init__(self, address, ctx, store, *, authorize=None):
        self.authorize = authorize
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self.store = store
        self.ctx = ctx
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(address, Exchange)
        try:
            self.store.reconcile()
        except BaseException:
            self.server_close()
            raise
        self.next_check = time.monotonic() + 5

    def service_actions(self):
        # Also expire lost workers when there are no more incoming polls.
        if time.monotonic() < self.next_check:
            return
        if self.authorize is not None:
            self.authorize()
        try:
            self.store.reconcile()
        except sqlite3.OperationalError as exc:
            if not database_busy(exc):
                raise
            print("Controller database busy. Maintenance deferred.", file=sys.stderr, flush=True)
        finally:
            self.next_check = time.monotonic() + 5

    def process_request(self, request, client_address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        if not isinstance(request, socket.socket):
            self.slots.release()
            return
        try:
            request.settimeout(8)
            with self.ctx.wrap_socket(request, server_side=True) as conn:
                self.finish_request(conn, client_address)
        except OSError:
            request.close()
        finally:
            self.slots.release()


class RoutedHTTPS(HTTPSConnection):
    def __init__(self, host, port, ctx, address):
        super().__init__(host, port, timeout=8, context=ctx)
        self.tls_context = ctx
        self.address = str(ip_address(address))

    def connect(self):
        raw = socket.create_connection((self.address, self.port), timeout=8)
        try:
            self.sock = self.tls_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class Client:
    def __init__(self, host, port, ctx, node, key, server_pin, connect_ip=None):
        self.connect_ip = (
            str(ip_address(connect_ip)) if connect_ip is not None else None
        )
        self.host, self.port, self.ctx = host, port, ctx
        self.node, self.key, self.pin = node, key, server_pin

    def __call__(self, body):
        body = dict(body, nonce=str(uuid4()), sent=int(time.time()))
        data = encode(
            dict(node=self.node, body=body, mac=tag(self.key, "request", body))
        )
        if len(data) > MAX_BYTES:
            raise ValueError("Request too large")
        connection = (
            RoutedHTTPS(self.host, self.port, self.ctx, self.connect_ip)
            if self.connect_ip
            else HTTPSConnection(self.host, self.port, timeout=8, context=self.ctx)
        )
        try:
            connection.connect()
            cert = getattr(connection.sock, "getpeercert")(binary_form=True)
            if hashlib.sha256(cert).hexdigest() != self.pin:
                raise PermissionError("Unexpected controller certificate")
            connection.request(
                "POST", "/v1/evidence", data, {"Content-Type": "application/json"}
            )
            response = connection.getresponse()
            if response.status in (429, 502, 503, 504):
                raise ConnectionError("Controller temporarily unavailable")
            if response.status in (401, 403):
                raise ExchangeDenied(f"Controller denied {body['action']} for executor {self.node}")
            if response.status != 200:
                raise RuntimeError(f"Controller returned HTTP {response.status} for executor {self.node}")
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("Reply too large")
            reply = decode(raw)
            result = reply["body"]
            if result["nonce"] != body["nonce"] or not hmac.compare_digest(
                reply["mac"], tag(self.key, "response", result)
            ):
                raise PermissionError("Invalid response authentication")
            return result
        finally:
            connection.close()
