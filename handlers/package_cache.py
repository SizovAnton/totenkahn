import hashlib
import socket
import ssl
from urllib.error import HTTPError, URLError
from http.client import HTTPException, RemoteDisconnected
import json
import os
from handlers.file_operations import replace_file
import stat
import tempfile
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from handlers.component_inventory import (
    reject_duplicate_keys,
    reject_json_constant,
    require_fields,
    require_sha256,
    require_text,
)


def validate_https_url(value: str) -> None:
    require_text(value, "Package URL")
    parsed = urlsplit(value)

    if (
        (parsed.scheme != "https")
        or (not parsed.hostname)
        or (parsed.username is not None)
        or (parsed.password is not None)
        or parsed.fragment
        or any((character.isspace() for character in value))
    ):
        raise ValueError("Package URL must be an HTTPS URL without credentials")


def validate_package(package: dict) -> dict:
    require_fields(
        package,
        {"component_id", "version", "url", "size", "sha256"},
        "Locked package",
    )
    require_text(package["component_id"], "Package component_id")
    require_text(package["version"], "Package version or revision")
    validate_https_url(package["url"])

    if type(package["size"]) is not int or package["size"] <= 0:
        raise ValueError("Package size must be a positive integer")

    if package["sha256"] is None:
        raise ValueError("Package SHA-256 is required")

    require_sha256(package["sha256"], "Package SHA-256")

    return package


def load_dependency_lock(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as file:
        lock = json.load(
            file,
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_json_constant,
        )

    require_fields(lock, {"schema_version", "packages"}, "Dependency lock")

    if type(lock["schema_version"]) is not int or lock["schema_version"] != 1:
        raise ValueError("Unsupported dependency lock schema_version")

    packages = lock["packages"]

    if not isinstance(packages, list) or not packages:
        raise ValueError("Dependency lock must contain packages")

    seen = set()

    for package in packages:
        validate_package(package)
        component_id = package["component_id"]

        if component_id in seen:
            raise ValueError(f"Duplicate locked component: {component_id}")

        seen.add(component_id)

    return lock


def verify_package_file(path: Path, package: dict) -> None:
    validate_package(package)
    metadata = path.lstat()
    attributes = getattr(metadata, "st_file_attributes", 0)

    if not stat.S_ISREG(metadata.st_mode) or attributes & 1024:
        raise ValueError(f"Package cache entry must be a regular file: {path}")

    if metadata.st_size != package["size"]:
        raise ValueError(f"Package size mismatch: {path}")

    digest = hashlib.sha256()
    size = 0

    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            size += len(chunk)

            if size > package["size"]:
                raise ValueError(f"Package exceeds its locked size: {path}")

            digest.update(chunk)

    if size != package["size"]:
        raise ValueError(f"Package size mismatch: {path}")

    if digest.hexdigest() != package["sha256"]:
        raise ValueError(f"Package SHA-256 mismatch: {path}")


class HTTPSRedirectHandler(HTTPRedirectHandler):

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_https_url(newurl)

        return super().redirect_request(req, fp, code, msg, headers, newurl)


def obtain_package(
    package: dict,
    cache_dir: Path,
    *,
    offline: bool = False,
    timeout_seconds: int = 30,
    attempts: list | None = None,
) -> dict:
    validate_package(package)

    if type(timeout_seconds) is not int or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be a positive integer")

    cache_dir = Path(cache_dir)
    target = cache_dir / f"{package['sha256']}.package"

    try:
        target.lstat()
    except FileNotFoundError:
        cached = False
    else:
        cached = True

    if cached:
        verify_package_file(target, package)

        return {
            "component_id": package["component_id"],
            "version": package["version"],
            "path": str(target),
            "sha256": package["sha256"],
            "source": "cache",
        }

    if offline:
        raise FileNotFoundError(
            f"Verified package is unavailable in offline cache: {package['component_id']}",
        )

    cache_dir.mkdir(parents=True, exist_ok=True)
    history = attempts if attempts is not None else []
    initial = len(history)
    deadline = time.monotonic() + 300
    delays = (2, 5)
    limit = len(delays) + 1
    for attempt in range(1, limit + 1):
        print(
            f"Connecting: {package['component_id']} (attempt {attempt}/{limit})",
            file=sys.stderr,
            flush=True,
        )
        try:
            result = _download_once(package, target, timeout_seconds, deadline)
        except (PackageTransferError, ValueError) as exc:
            message = str(exc)
            transient = isinstance(exc, PackageTransferError) and exc.transient
            history.append({
                "component_id": package["component_id"],
                "attempt": attempt,
                "reason": message,
            })
            if not transient or attempt == limit or time.monotonic() + delays[attempt - 1] >= deadline:
                raise
            delay = delays[attempt - 1]
            print(f"{message}. Retrying in {delay}s", file=sys.stderr, flush=True)
            time.sleep(delay)
        else:
            if len(history) > initial:
                result["failed_attempts"] = history[initial:]
            return result
    raise RuntimeError("Unexpected end of package download")


class PackageTransferError(OSError):
    def __init__(self, message, transient):
        super().__init__(message)
        self.transient = transient


def _network_call(url, operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except (OSError, HTTPException) as exc:
        raise PackageTransferError(*_describe_failure(exc, url)) from exc


def _describe_failure(exc, url):
    host = urlsplit(url).hostname
    if isinstance(exc, HTTPError):
        exc.close()
        return f"Package download HTTP {exc.code} from {host}", False
    if isinstance(exc, ValueError):
        return str(exc), False
    cause = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(cause, ssl.SSLError):
        category = "TLS verification or negotiation"
        transient = False
    elif isinstance(cause, socket.gaierror):
        category = "DNS resolution"
        transient = cause.errno in (socket.EAI_AGAIN, 11002)
    elif isinstance(cause, TimeoutError):
        category = "transfer timeout"
        transient = True
    elif isinstance(cause, (RemoteDisconnected, ConnectionResetError, ConnectionAbortedError)):
        category = "disconnected"
        transient = True
    else:
        category = "connection"
        transient = False
    return f"Package download {category} failed for {host} ({type(cause).__name__})", transient


def _download_once(package, target, timeout_seconds, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Package download exceeded its transfer time budget")
    cache_dir = target.parent
    request = Request(
        package["url"],
        headers={"User-Agent": "TOTENKAHN-PackageFetcher/1", "Accept-Encoding": "identity"},
    )
    opener = build_opener(HTTPSRedirectHandler())
    temporary_path = None

    try:
        with _network_call(
            package["url"], opener.open, request, timeout=min(timeout_seconds, remaining)
        ) as response:
            if response.getcode() != 200:
                raise ValueError("Package server did not return HTTP 200")

            validate_https_url(response.geturl())

            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=cache_dir,
                prefix=".download-",
                suffix=".part",
                delete=False,
            ) as file:
                temporary_path = Path(file.name)
                received = 0
                started = time.monotonic()
                last_report = started
                print(
                    f"Downloading: {package['component_id']} ({package['size']} bytes)",
                    file=sys.stderr,
                    flush=True,
                )

                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Package download exceeded its transfer time budget")

                    chunk = _network_call(package["url"], response.read1, 64 * 1024)

                    if not chunk:
                        break

                    received += len(chunk)

                    if received > package["size"]:
                        raise ValueError("Downloaded package exceeds locked size")

                    file.write(chunk)
                    now = time.monotonic()

                    if now - last_report >= 2 or received == package["size"]:
                        file.flush()
                        percent = received * 100 / package["size"]
                        elapsed = now - started
                        rate = received / max(elapsed, 0.001)
                        remaining = (package["size"] - received) / rate
                        print(
                            f"Downloading {package['component_id']}: {received}/{package['size']} bytes ({percent:.1f}%); {rate / 1024:.1f} KiB/s; elapsed {elapsed:.0f}s; ETA {remaining:.0f}s",
                            file=sys.stderr,
                            flush=True,
                        )
                        last_report = now

                file.flush()
                os.fsync(file.fileno())

        verify_package_file(temporary_path, package)
        replace_file(temporary_path, target)
        temporary_path = None

        return {
            "component_id": package["component_id"],
            "version": package["version"],
            "path": str(target),
            "sha256": package["sha256"],
            "source": "download",
        }
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
