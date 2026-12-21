"""Public certificate metadata. Peer trust is checked by TLS on every connection."""

from datetime import datetime, timezone
import hashlib
import ssl
import tempfile
import time
from pathlib import Path
import _ssl

from handlers.installation import plain_path

DEFAULT_WARNING = 30 * 86400


def validity(start, end, *, warn_before=DEFAULT_WARNING):
    current = time.time()
    state = (
        "not_yet_valid"
        if current < start
        else (
            "expired"
            if current >= end
            else "expiring" if end - current <= warn_before else "valid"
        )
    )
    return dict(
        validity=state,
        warning_seconds=warn_before,
        seconds_remaining=int(end - current),
        not_before=datetime.fromtimestamp(start, timezone.utc).isoformat(),
        not_after=datetime.fromtimestamp(end, timezone.utc).isoformat(),
        days_remaining=int((end - current) // 86400),
    )


def inspect_certificate(path, *, required=False, warn_before=DEFAULT_WARNING):
    with plain_path(path).open("rb") as stream:
        raw = stream.read(131073)
    if (
        len(raw) > 131072
        or raw.count(b"-----BEGIN") != 1
        or raw.count(b"-----END") != 1
    ):
        raise ValueError("Supply one PEM certificate without private keys")
    der = ssl.PEM_cert_to_DER_cert(raw.decode("ascii").strip())
    decode = getattr(_ssl, "_test_decode_cert", None)
    if decode is None:
        raise RuntimeError("Certificate metadata unavailable in this Python runtime")
    with tempfile.TemporaryDirectory() as temp:
        cert = Path(temp) / "public.pem"
        cert.write_text(ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
        info = decode(str(cert))
    start = ssl.cert_time_to_seconds(info["notBefore"])
    end = ssl.cert_time_to_seconds(info["notAfter"])
    dates = validity(start, end, warn_before=warn_before)
    if required and dates["validity"] not in ("valid", "expiring"):
        raise ValueError(f"Certificate {path}: {dates['validity']}")
    return dict(
        fingerprint=hashlib.sha256(der).hexdigest(),
        start=start,
        end=end,
        names=[
            value
            for kind, value in info.get("subjectAltName", ())
            if kind in ("DNS", "IP Address")
        ],
        **dates,
    )
