"""Bounded retries for individual filesystem operations, never whole transactions."""

import ctypes
import os
from pathlib import Path
import stat
import sys
import time

_DELAYS = (0.05, 0.1, 0.2, 0.4, 0.8, 1.0)


def retry_io(operation, path, action, *, source=None, codes=(5, 32, 33)):
    for attempt in range(1, len(_DELAYS) + 2):
        try:
            return action()
        except OSError as exc:
            code = getattr(exc, "winerror", None)
            if code in codes and attempt <= len(_DELAYS):
                time.sleep(_DELAYS[attempt - 1])
                continue
            detail = exc.strerror or str(exc)
            message = (
                f"{operation} of {path} failed after {attempt} attempt(s): {detail}"
            )
            if exc.strerror is None:
                exc.args = (message,)
            else:
                exc.strerror = message
            setattr(
                exc,
                "file_operation",
                dict(
                    operation=operation,
                    path=str(path),
                    attempts=attempt,
                    source=str(source) if source is not None else None,
                    winerror=code,
                    errno=exc.errno,
                ),
            )
            raise


def identity(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
        raise ValueError(f"Linked publication path: {path}")
    if not info.st_ino:
        raise ValueError(f"Cannot identify publication path: {path}")
    return info.st_dev, info.st_ino


def replace_file(source, destination):
    source, destination = Path(source), Path(destination)

    def existing():
        try:
            return identity(destination)
        except FileNotFoundError:
            return None

    original = identity(source)
    previous = existing()

    def publish():
        if identity(source) != original:
            raise ValueError(f"Temporary file changed: {source}")
        if existing() != previous:
            raise ValueError(f"Destination changed during replacement: {destination}")
        os.replace(source, destination)

    retry_io("Atomic replacement", destination, publish, source=source)


def _rename_new(source, destination):
    if os.name == "nt":
        # Windows rename rejects an existing destination, including empty folders.
        os.rename(source, destination)
        return
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        # AT_FDCWD, RENAME_NOREPLACE
        result = libc.renameat2(
            -100, os.fsencode(source), -100, os.fsencode(destination), 1
        )
    elif sys.platform == "darwin" and hasattr(libc, "renamex_np"):
        result = libc.renamex_np(os.fsencode(source), os.fsencode(destination), 4)
    else:
        raise OSError("Exclusive directory rename unavailable")
    if result:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(destination))


def publish_directory(source, destination, owner):
    parent = identity(destination.parent)

    def publish():
        if identity(source) != owner or identity(destination.parent) != parent:
            raise ValueError("Directory changed during publication")
        _rename_new(source, destination)

    retry_io("Exclusive directory rename", destination, publish, source=source)


def remove_owned(path, owner, *, directory=False):
    """Retry cleanup only while the original object is still at this name."""
    import shutil

    def remove():
        try:
            current = identity(path)
        except FileNotFoundError:
            return
        if current != owner:
            raise ValueError(f"Refusing to remove replaced path: {path}")
        if directory:
            shutil.rmtree(path)
        else:
            path.unlink()

    retry_io("Owned cleanup", path, remove, codes=(32, 33))
