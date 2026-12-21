from handlers.host_guard import taskkill
import os
import subprocess
import sys
import time


def terminate_process(process):
    """Stop a live process, returning whether tree termination was requested successfully."""
    if process.poll() is not None:
        return True

    stopped = True
    if sys.platform == "win32":
        try:
            result = subprocess.run(
                [taskkill(), "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                timeout=10,
                check=False,
            )
            stopped = result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            stopped = False

    if process.poll() is None:
        process.kill()

    process.wait(timeout=15)
    return stopped


def retry_sharing_violation(operation):
    """Retry only transient Windows sharing and lock violations."""
    for delay in (0.05, 0.1, 0.2, 0.4, 0.8, 1.0, None):
        try:
            operation()
            return
        except OSError as exc:
            if delay is None or getattr(exc, "winerror", None) not in (32, 33):
                raise
            time.sleep(delay)


def _check_log(path):
    if sys.platform != "win32":
        return
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    open_file.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    # Open for reading only. Allow readers and deletion, deny active writers.
    # OPEN_REPARSE_POINT avoids following a substituted link.
    handle = open_file(str(path), 0x80000000, 0x1 | 0x4, None, 3, 0x00200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    if not close(handle):
        raise ctypes.WinError(ctypes.get_last_error())


def finish_worker(process, *logs):
    """Caller must close its copies of the log handles before finishing."""
    try:
        stopped = terminate_process(process)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Worker exit not confirmed before timeout") from exc
    if not stopped:
        raise RuntimeError("Windows worker tree termination could not be confirmed")
    if os.name == "nt":
        for path in logs:
            try:
                retry_sharing_violation(lambda: _check_log(path))
            except OSError as exc:
                raise RuntimeError(
                    f"Cannot confirm release of {path.name}: {exc}"
                ) from exc
    return process.returncode
