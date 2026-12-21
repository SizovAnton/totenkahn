from array import array
from collections import Counter
import ctypes as c
import json
import os
from pathlib import Path
import sys

STATES = (
    "missing",
    "null",
    "empty",
    "multivalue",
    "number",
    "unsupported_type",
    "value",
    "conflict",
)
FALLBACK = 255


def load_kernel():
    directory = Path(
        getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1] / "build/native")
    )
    library = c.CDLL(
        str(
            directory
            / ("tk_columns.dll" if sys.platform == "win32" else "tk_columns.so")
        )
    )
    kernel = library.tk_columns_v1
    kernel.argtypes = [
        c.c_char_p,
        c.POINTER(c.c_uint32),
        c.c_uint32,
        c.POINTER(c.c_char_p),
        c.c_uint32,
        c.c_char_p,
        c.c_int,
        c.c_uint32,
        c.POINTER(c.c_ubyte),
    ]
    kernel.restype = c.c_int
    return kernel


def batches(rows, workload=None):
    items = []
    size = 0
    for row in rows:
        length = sum(len(item) for item in row if isinstance(item, str)) * 4
        if items and (
            len(items) >= 4096
            or size + length > (workload.batch if workload else 8388608)
        ):
            if workload:
                workload.check()
            yield items
            items = []
            size = 0
        items.append(row)
        size += length
    if items:
        if workload:
            workload.check()
        yield items


class Columns:
    def __init__(self, mode="auto", threads=None, workload=None):
        if mode not in ("auto", "native", "python"):
            raise ValueError("Invalid column engine")
        if threads is not None and (type(threads) is not int or not 1 <= threads <= 64):
            raise ValueError("Thread limit must be between 1 and 64")
        cpus = getattr(os, "process_cpu_count", os.cpu_count)() or 1
        self.workload = workload
        self.limit = workload.ceiling if workload else min(cpus, threads or 8)
        self.mode = mode
        self.kernel = None
        self.reason = None
        self.native_rows = 0
        self.python_rows = 0
        self.workers = 0
        self.cooldown = {}
        self.adaptive_rows = 0
        self.batches = 0
        if mode != "python":
            try:
                self.kernel = load_kernel()
            except (OSError, AttributeError):
                self.unavailable("Library missing or incompatible")

    def unavailable(self, reason):
        if self.mode == "native":
            raise ValueError("Native column engine unavailable: " + reason)
        self.kernel = None
        self.reason = reason

    def summary(self):
        return dict(
            requested=self.mode,
            available="native" if self.kernel else "python",
            thread_limit=self.limit,
            peak_threads=self.workers,
            native_rows=self.native_rows,
            python_rows=self.python_rows,
            fallback_reason=self.reason,
            native_batches=self.batches,
            adaptive_python_rows=self.adaptive_rows,
        )

    def scan(self, values, keys, op=0, expected=""):
        """Return state columns or predicate flags. A 255 in column zero delegates the row to Python."""
        count = len(values)
        if (
            not self.kernel
            or not 1 <= len(keys) <= 64
            or any("\0" in k for k in [*keys, expected])
            or sum(map(len, values)) > 8388608
        ):
            self.python_rows += count
            return None
        if not 1 <= count <= 4096:
            raise ValueError("Invalid batch size")
        if self.mode == "auto" and self.cooldown.get(op, 0) > 0:
            self.cooldown[op] -= 1
            self.adaptive_rows += count
            self.python_rows += count
            return None
        packed = bytearray()
        offsets = array("I", [0])
        for item in values:
            encoded = item.encode("utf-8")
            if len(packed) + len(encoded) > 8388608:
                self.python_rows += count
                return None
            packed.extend(encoded)
            offsets.append(len(packed))
        names = (c.c_char_p * len(keys))(*(key.encode("utf-8") for key in keys))
        output = (c.c_ubyte * (count * len(keys)))()
        workers = min(
            self.workload.workers if self.workload else self.limit,
            1 + len(packed) // 262144,
            count,
        )
        buffer = (c.c_char * len(packed)).from_buffer(packed)
        if self.kernel(
            buffer,
            (c.c_uint32 * (count + 1)).from_buffer(offsets),
            count,
            names,
            len(keys),
            expected.encode("utf-8"),
            op,
            workers,
            output,
        ):
            self.unavailable("Column batch failed")
            self.python_rows += count
            return None
        result = bytes(output)
        missed = result[:count].count(FALLBACK)
        self.batches += 1
        if self.mode == "auto" and count >= 128 and missed * 10 >= count * 9:
            self.cooldown[op] = 3
        self.native_rows += count - missed
        self.python_rows += missed
        self.workers = max(self.workers, workers)
        return result

    def field_states(self, rows, totals):
        values = [row[0] for row in rows]
        keys = list(json.loads(values[0])) if self.kernel else []
        data = self.scan(values, keys)
        if data is not None:
            n = len(values)
            partial = FALLBACK in data[:n]
            for column, key in enumerate(keys):
                codes = data[column * n : (column + 1) * n]
                if partial:
                    codes = bytes(
                        code for code, flag in zip(codes, data[:n]) if flag != FALLBACK
                    )
                if codes:
                    counts = totals.setdefault(key, Counter())
                    for code, state in enumerate(STATES):
                        if amount := codes.count(code):
                            counts[state] += amount
        for i, value in enumerate(values):
            if data is None or data[i] == FALLBACK:
                for key, trace in json.loads(value).items():
                    state = trace.get(
                        "state", "value" if trace.get("present") else "missing"
                    )
                    totals.setdefault(key, Counter())[state] += 1

    def filter_rows(self, rows, filters, reference):
        conditions = filters.get("fields", [])
        if "provider" in filters:
            conditions = [
                {"path": "/provider", "value": filters["provider"], "op": "equals"},
                *conditions,
            ]
        condition = conditions[0]
        path = condition["path"]
        expected = condition["value"]
        supported = (
            path.count("/") == 1
            and "~" not in path
            and isinstance(expected, str)
            and condition["op"] != "exists"
        )
        for batch in batches(rows, self.workload):
            flags = None
            if supported:
                flags = self.scan(
                    [row[4] for row in batch],
                    [path[1:]],
                    2 if condition["op"] == "contains" else 1,
                    expected,
                )
            else:
                self.python_rows += len(batch)
            for i, row in enumerate(batch):
                if flags is not None and flags[i] == 0:
                    continue
                if flags is not None and flags[i] == 1 and len(conditions) == 1:
                    yield row
                    continue
                event = json.loads(row[4])
                if (
                    "provider" not in filters
                    or event.get("provider") == filters["provider"]
                ) and reference(event, filters):
                    yield row
