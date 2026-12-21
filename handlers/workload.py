from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import time
from uuid import uuid4

from handlers.resource_budget import ResourceLimitError, process_rss, directory_bytes

MIB = 1024**2


def seconds(value):
    match = re.fullmatch(r"([1-9][0-9]{0,8})([smhd]?)", str(value))
    if not match:
        raise ValueError("Use a positive duration such as 30s, 15m, 12h or 3d")
    amount = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
    if amount > 2147483647:
        raise ValueError("Duration exceeds supported seconds")
    return amount


@dataclass(frozen=True)
class AdmissionWindow:
    issued: datetime
    ttl: int

    def __post_init__(self):
        if self.issued.utcoffset() is None or type(self.ttl) is not int:
            raise ValueError("Expected an aware timestamp and integer TTL in seconds")
        seconds(self.ttl)

    def accepts(self, now):
        age = (
            now.astimezone(timezone.utc) - self.issued.astimezone(timezone.utc)
            if now.utcoffset() is not None
            else None
        )
        return age is not None and timedelta(0) <= age < timedelta(seconds=self.ttl)


def host_sample():
    if sys.platform == "win32":
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        idle, system, user = (ctypes.c_ulonglong() for _ in range(3))
        ticks = None
        if kernel.GetSystemTimes(
            ctypes.byref(idle), ctypes.byref(system), ctypes.byref(user)
        ):
            ticks = (idle.value, system.value + user.value)

        class Memory(ctypes.Structure):
            _fields_ = [
                ("length", ctypes.c_uint32),
                ("load", ctypes.c_uint32),
                ("physical", ctypes.c_ulonglong),
                ("available", ctypes.c_ulonglong),
                ("rest", ctypes.c_ulonglong * 5),
            ]

        memory = Memory()
        memory.length = ctypes.sizeof(memory)
        return ticks, (
            memory.available
            if kernel.GlobalMemoryStatusEx(ctypes.byref(memory))
            else None
        )
    if sys.platform == "linux":
        try:
            with Path("/proc/stat").open() as stream:
                values = list(map(int, stream.readline().split()[1:9]))
            available = next(
                line
                for line in Path("/proc/meminfo").read_text().splitlines()
                if line.startswith("MemAvailable:")
            )
            return (values[3] + values[4], sum(values)), int(
                available.split()[1]
            ) * 1024
        except (OSError, ValueError, IndexError, StopIteration):
            pass
    return None, None


@contextmanager
def participation(folder):
    folder.mkdir(exist_ok=True, parents=True)
    marker = folder / f"{os.getpid()}-{uuid4().hex}.job"
    marker.touch(exist_ok=False)
    try:
        yield
    finally:
        marker.unlink(missing_ok=True)


class Workload:
    def __init__(
        self,
        profile="production",
        strategy="auto",
        threads=None,
        memory=None,
        reserve=None,
        duration=None,
        verbosity=0,
        registry=None,
        output_mib=None,
        shared_mib=None,
    ):
        if profile not in ("production", "lab") or strategy not in (
            "auto",
            "performance",
            "custom",
        ):
            raise ValueError("Invalid resource profile or strategy")
        for value in (threads, memory, reserve, duration, output_mib, shared_mib):
            if value is not None and (type(value) is not int or value < 1):
                raise ValueError("Resource limits must be positive integers")
        if strategy == "custom" and all(
            v is None
            for v in (threads, memory, reserve, duration, output_mib, shared_mib)
        ):
            raise ValueError("Custom strategy requires a resource limit")
        self.profile = profile
        self.strategy = strategy
        self.verbosity = verbosity
        self.registry = registry
        self.output_limit = output_mib * MIB if output_mib else None
        self.output = None
        self.shared = shared_mib * MIB if shared_mib else None
        self.memory = memory * MIB if memory else None
        self.reserve = (
            max(32, reserve or (256 if profile == "production" else 32)) * MIB
        )
        self.duration = duration
        self.cpus = getattr(os, "process_cpu_count", os.cpu_count)() or 1
        self.ceiling = min(
            64,
            self.cpus,
            threads or (8 if profile == "production" and strategy == "auto" else 64),
        )
        self.workers = self.ceiling
        self.batch = 8 * MIB
        self.path = None
        self.started = time.monotonic()
        self.last = None
        self.previous = None
        self.samples = 0
        self.peak_rss = None
        self.minimum_disk = None
        self.adjustments = 0
        self.metrics = {}
        self.reason = "initial"
        self.stop = None

    def bind(self, path):
        if self.output is None:
            self.output = Path(path).resolve()
        self.path = Path(path).resolve()
        while not self.path.exists():
            if self.path.parent == self.path:
                raise ValueError("No accessible output volume")
            self.path = self.path.parent
        self.check(force=True)

    def peers(self, rss):
        if self.registry is None:
            return 1, rss
        count = 0
        readings = {os.getpid(): rss}
        for marker in self.registry.glob("*.job"):
            raw = marker.name.partition("-")[0]
            if not raw.isdecimal() or len(raw) > 10 or not 0 < int(raw) <= 4294967295:
                continue
            pid = int(raw)
            if pid not in readings:
                readings[pid] = process_rss(pid)
            if readings[pid] is not None:
                count += 1
        total = sum(v for v in readings.values() if v is not None)
        return max(1, count), total if rss is not None else None

    def check(self, force=False):
        if self.stop:
            raise self.stop
        now = time.monotonic()
        if self.duration and now - self.started >= self.duration:
            self.block("elapsed_seconds", self.duration, int(now - self.started))
        if not force and self.last is not None and now - self.last < 0.5:
            return
        ticks, available = host_sample()
        cpu = None
        if ticks and self.previous and ticks[1] > self.previous[1]:
            cpu = max(
                0,
                min(
                    100,
                    round(
                        100
                        * (
                            1
                            - (ticks[0] - self.previous[0])
                            / (ticks[1] - self.previous[1])
                        )
                    ),
                ),
            )
        if cpu is None:
            cpu = self.metrics.get("cpu_percent")
        self.previous = ticks
        self.last = now
        self.samples += 1
        rss = process_rss(os.getpid())
        free = shutil.disk_usage(self.path).free if self.path else None
        if rss is not None:
            self.peak_rss = max(self.peak_rss or 0, rss)
        if free is not None:
            self.minimum_disk = (
                free if self.minimum_disk is None else min(self.minimum_disk, free)
            )
        jobs, shared_rss = self.peers(rss)
        self.metrics = dict(
            cpu_percent=cpu,
            free_memory=available,
            rss=rss,
            free_disk=free,
            active_jobs=jobs,
            shared_rss=shared_rss,
        )
        if self.output_limit and self.output and self.output.is_dir():
            used = directory_bytes(self.output)
            self.metrics["output_bytes"] = used
            if used >= self.output_limit:
                self.block("output_bytes", self.output_limit, used)
        if free is not None and free <= self.reserve:
            self.block("minimum_free_disk_bytes", self.reserve, free)
        if self.shared and (shared_rss is None or shared_rss >= self.shared):
            self.block("shared_rss_bytes", self.shared, shared_rss)
        if self.memory and (rss is None or rss >= self.memory):
            self.block("rss_bytes", self.memory, rss)
        if available is not None and available < 32 * MIB:
            self.block("minimum_free_memory_bytes", 32 * MIB, available)
        workers = self.ceiling
        batch = 8 * MIB
        reasons = []
        if self.profile == "production":
            workers = min(workers, max(1, self.cpus // jobs))
            if jobs > 1:
                reasons.append("shared CPU")
            if self.strategy == "auto" and cpu is not None and cpu >= 75:
                workers = min(workers, max(1, self.cpus * (100 - cpu) // 100))
                batch = 2 * MIB
                reasons.append("CPU pressure")
        headroom = []
        if self.memory and rss is not None:
            headroom.append(self.memory - rss)
        if self.shared and shared_rss is not None:
            headroom.append((self.shared - shared_rss) // jobs)
        if available is not None:
            headroom.append((available - 32 * MIB) // jobs)
        if (
            headroom
            and min(headroom) < 64 * MIB
            or (available is not None and available // jobs < 256 * MIB)
        ):
            workers = 1
            batch = min(MIB // 4, max(4096, min(headroom) // 8))
            reasons.append("memory pressure")
        if free is not None and free - self.reserve < 64 * MIB:
            batch = min(batch, MIB // 4)
            reasons.append("disk pressure")
        if (
            self.output_limit
            and self.output_limit - self.metrics.get("output_bytes", 0) < 8 * MIB
        ):
            batch = min(batch, MIB // 4)
            reasons.append("output pressure")
        if (workers, batch) != (self.workers, self.batch):
            self.adjustments += 1
        reason = ", ".join(reasons) or "within budget"
        changed = (workers, batch, reason) != (self.workers, self.batch, self.reason)
        self.workers, self.batch, self.reason = workers, batch, reason
        if self.verbosity and (changed or self.verbosity > 1):
            detail = f" {self.metrics}" if self.verbosity > 1 else ""
            print(
                f"Resources: {self.profile}/{self.strategy}, threads <= {workers}, batch <= {batch} bytes, {reason}{detail}",
                file=sys.stderr,
                flush=True,
            )

    def before_copy(self, size):
        self.check(force=True)
        free = self.metrics["free_disk"]
        if free is not None and free - size <= self.reserve:
            self.block("minimum_free_disk_bytes", self.reserve, free - size)
        if (
            self.output_limit
            and self.metrics.get("output_bytes", 0) + size >= self.output_limit
        ):
            self.block(
                "output_bytes",
                self.output_limit,
                self.metrics.get("output_bytes", 0) + size,
            )

    def block(self, resource, limit, observed):
        self.stop = ResourceLimitError(resource, limit, observed)
        raise self.stop

    def summary(self):
        return dict(
            profile=self.profile,
            strategy=self.strategy,
            thread_ceiling=self.ceiling,
            threads=self.workers,
            batch_bytes=self.batch,
            max_output_bytes=self.output_limit,
            max_rss_bytes=self.memory,
            shared_rss_budget_bytes=self.shared,
            min_free_disk_bytes=self.reserve,
            time_budget_seconds=self.duration,
            samples=self.samples,
            sampled_peak_rss_bytes=self.peak_rss,
            sampled_min_free_disk_bytes=self.minimum_disk,
            adjustments=self.adjustments,
            reason=str(self.stop) if self.stop else self.reason,
            **self.metrics,
        )


@contextmanager
def monitored_query(connection, workload):
    if workload is None:
        yield
        return

    failure = []

    def monitor():
        try:
            workload.check()
        except BaseException as exc:
            failure.append(exc)
            return 1
        return 0

    connection.set_progress_handler(monitor, 10000)
    try:
        yield
    except sqlite3.OperationalError as exc:
        if failure:
            raise failure[0] from exc
        raise
    finally:
        connection.set_progress_handler(None, 0)
