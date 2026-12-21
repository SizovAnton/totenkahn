"""Host role and trusted Windows executable checks for privileged operations."""

import ctypes
import os
import sys
from pathlib import Path


def system_directory():
    if sys.platform != "win32":
        raise OSError("Windows host check requires Windows")
    buffer = ctypes.create_unicode_buffer(32768)
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    size = kernel.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < size < len(buffer) or not Path(buffer.value).is_absolute():
        raise PermissionError("Cannot locate Windows system directory")
    return Path(buffer.value)


def taskkill():
    return (
        str(system_directory() / "taskkill.exe") if os.name == "nt" else "taskkill.exe"
    )


def powershell():
    if os.name != "nt":
        return "powershell.exe"
    shell = system_directory() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not shell.is_file():
        raise FileNotFoundError(
            "Windows PowerShell is unavailable in the system directory"
        )
    return str(shell)


def machine_role():
    if sys.platform != "win32":
        raise OSError("Windows host check requires Windows")
    api = ctypes.WinDLL(str(system_directory() / "netapi32.dll"))
    data = ctypes.c_void_p()
    query = api.DsRoleGetPrimaryDomainInformation
    query.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    query.restype = ctypes.c_uint32
    if query(None, 1, ctypes.byref(data)) or not data.value:
        raise PermissionError("Cannot establish Windows machine role")
    try:
        return ctypes.c_int.from_address(data.value).value
    finally:
        api.DsRoleFreeMemory.argtypes = [ctypes.c_void_p]
        api.DsRoleFreeMemory.restype = None
        api.DsRoleFreeMemory(data)


def require_member_or_standalone(operation):
    if os.name == "nt" and machine_role() not in (0, 1, 2, 3):
        raise PermissionError(
            f"{operation} is blocked on domain controllers and unknown host roles"
        )
