from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = sys.platform == "win32"


def build():
    folder = ROOT / "build/native"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / ("tk_columns.dll" if WINDOWS else "tk_columns.so")
    source = ROOT / "native/columns.cpp"
    if not source.is_file():
        raise RuntimeError("Missing native/columns.cpp")
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        output = Path(temp) / target.name
        if WINDOWS and (shutil.which("cl") or not shutil.which("g++")):
            prefix = []
            if not shutil.which("cl"):
                locator = (
                    Path(os.environ["ProgramFiles(x86)"])
                    / "Microsoft Visual Studio/Installer/vswhere.exe"
                )
                location = subprocess.check_output(
                    [
                        locator,
                        "-latest",
                        "-products",
                        "*",
                        "-requires",
                        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                        "-property",
                        "installationPath",
                    ],
                    text=True,
                ).strip()
                if not location:
                    raise FileNotFoundError(
                        "Install Visual Studio C++ Build Tools or MinGW-w64"
                    )
                prefix = [
                    "cmd.exe",
                    "/d",
                    "/c",
                    "call",
                    str(Path(location) / "VC/Auxiliary/Build/vcvars64.bat"),
                    "&&",
                ]
            command = prefix + [
                "cl",
                "/std:c++20",
                "/O2",
                "/EHsc",
                "/MT",
                "/LD",
                source,
                "/Fe:" + str(output),
            ]
        else:
            command = [
                "g++",
                "-std=c++20",
                "-O3",
                "-shared",
                "-pthread",
                *(["-static"] if WINDOWS else ["-fPIC", "-fvisibility=hidden"]),
                source,
                "-o",
                output,
            ]
        subprocess.run(command, cwd=temp, check=True)
        output.replace(target)
    return target


if __name__ == "__main__":
    try:
        print(build())
    except FileNotFoundError as error:
        print(f"Native compiler or input unavailable: {error}")
        raise SystemExit(3) from error
