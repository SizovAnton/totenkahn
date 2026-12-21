"""Interactive progress and Windows console input for manual observations."""
from contextlib import contextmanager
import sys
import threading
import time


@contextmanager
def progress(label, enabled=True):
    if not enabled or not sys.stderr.isatty() or "--json" in sys.argv:
        yield
        return
    start = time.monotonic()
    stop = threading.Event()

    def show(status):
        print(f"[{status}] {label}  elapsed={time.monotonic()-start:.1f}s",
              file=sys.stderr, flush=True)

    def heartbeat():
        while not stop.wait(3):
            show("STARTING")

    show("STARTING")
    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    result = "FAILED"
    try:
        yield
        result = "DONE"
    except KeyboardInterrupt:
        result = "INTERRUPTED"
        raise
    finally:
        stop.set()
        thread.join()
        show(result)


def next_key():
    if sys.platform != "win32":
        return None
    import msvcrt

    for _ in range(32):
        if not msvcrt.kbhit():
            break
        raw = msvcrt.getwch()
        if raw in ("\x00", "\xe0"):
            # Windows returns a second scan code which may resemble a letter.
            msvcrt.getwch()
            continue
        if raw == "\x03":
            raise KeyboardInterrupt
        if raw in ("d", "D", "p", "P", "r", "R", "\r"):
            return raw.lower()
    return None
