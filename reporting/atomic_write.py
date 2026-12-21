"""Publish a complete report without truncating the previous version."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
from handlers import file_operations as files


@contextmanager
def _writer(target: Path):
    owner = None
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.stem}-",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            owner = files.identity(temporary)
            yield stream
            stream.flush()
            os.fsync(stream.fileno())

        files.replace_file(temporary, target)
        temporary = None
    except OSError as exc:
        setattr(exc, "report_target", str(target))
        raise
    finally:
        if temporary is not None and owner is not None:
            try:
                files.remove_owned(temporary, owner)
            except (OSError, ValueError):
                # A locked temporary file must not obscure the original error.
                pass


def write_text(target: Path, text: str):
    with _writer(target) as stream:
        stream.write(text)


def write_json(target: Path, value, *, newline=True, ensure_ascii=False):
    with _writer(target) as stream:
        json.dump(value, stream, indent=2, ensure_ascii=ensure_ascii)
        if newline:
            stream.write("\n")
