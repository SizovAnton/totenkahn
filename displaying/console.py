import os
import sys
from rich.console import Console
from handlers.version import VERSION


def is_terminal(stream):
    try:
        return stream is not None and bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def configure_standard_streams():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)

        if not callable(reconfigure):
            continue

        if is_terminal(stream):
            reconfigure(errors="backslashreplace")
        else:
            reconfigure(encoding="utf-8", errors="backslashreplace")


def windows_console_mode(stream):
    import ctypes
    from ctypes import wintypes
    import msvcrt

    handle = getattr(msvcrt, "get_osfhandle")(stream.fileno())
    kernel32 = getattr(ctypes, "WinDLL")("kernel32", use_last_error=True)
    get_mode = kernel32.GetConsoleMode
    get_mode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    get_mode.restype = wintypes.BOOL
    mode = wintypes.DWORD()

    if not get_mode(wintypes.HANDLE(handle), ctypes.byref(mode)):
        raise OSError("Unable to read console mode")

    return mode.value


def console_capabilities(stream):
    terminal = is_terminal(stream)
    reason = "terminal_supports_ansi"
    ansi = terminal

    if not terminal:
        ansi, reason = False, "redirected_or_unavailable"
    elif "NO_COLOR" in os.environ:
        ansi, reason = False, "no_color_requested"
    elif os.environ.get("TTY_COMPATIBLE") == "0" or os.environ.get(
        "TERM", ""
    ).lower() in {"dumb", "unknown"}:
        ansi, reason = False, "plain_terminal_requested"
    elif sys.platform == "win32":
        try:
            ansi = bool(windows_console_mode(stream) & 0x0004)
            reason = "windows_vt_enabled" if ansi else "windows_vt_disabled"
        except (AttributeError, ImportError, OSError, ValueError, TypeError):
            ansi, reason = False, "windows_console_capabilities_unavailable"

    return {
        "interactive": terminal,
        "rendering": "ansi" if ansi else "plain",
        "reason": reason,
    }


def create_console(stream=None):
    configure_standard_streams()
    stream = sys.stdout if stream is None else stream
    ansi = console_capabilities(stream)["rendering"] == "ansi"

    return Console(
        file=stream,
        legacy_windows=False,
        force_terminal=ansi,
        color_system="auto" if ansi else None,
        markup=False,
        highlight=False,
    )


def show_startup_banner(arguments, stream=None):
    stream = sys.stderr if stream is None else stream

    if not is_terminal(stream) or not is_terminal(sys.stdout):
        return

    if "--json" in arguments or "--atomic-plan" in arguments:
        return

    if arguments and arguments[0] == "ci":
        return

    from rich.text import Text

    brand = Text("\n    T  O  T  E  N  K  A  H  N\n", style="bold cyan")
    brand.append(f"             v{VERSION}\n", style="dim")
    create_console(stream).print(brand)
