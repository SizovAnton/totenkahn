import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.columns import Columns, batches
from handlers.workload import Workload
from handlers.evidence import canonical, normalize, profile_for
from handlers.evidence_selection import matches_fields


def run(rows, threads):
    profile = profile_for("generic-v1")
    fixtures = []
    for i in range(64):
        event, trace, _ = normalize(
            dict(
                host="lab-" + str(i % 4),
                process_id=str(i),
                command_line="example.exe --" + ("review" if i % 2 else "benign"),
            ),
            profile,
        )
        fixtures.append((canonical(trace), canonical(event)))
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE sample(mapping,normalized)")
    connection.executemany("INSERT INTO sample VALUES (?,?)", fixtures)
    connection.execute(
        f"CREATE TEMP VIEW events AS WITH RECURSIVE seq(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM seq WHERE id<{rows}) SELECT id,mapping,normalized FROM seq JOIN sample ON sample.rowid=(id-1)%64+1"
    )
    filters = {
        "fields": [{"op": "contains", "value": "--review", "path": "/command_line"}]
    }
    results = {}
    try:
        for mode in ("python", "native", "auto"):
            policy = Workload(threads=threads)
            policy.check(force=True)
            engine = Columns(mode, threads, policy)
            totals = {}
            start = time.perf_counter()
            for batch in batches(
                connection.execute("SELECT mapping FROM events"), policy
            ):
                engine.field_states(batch, totals)
            quality = time.perf_counter() - start
            digest = hashlib.sha256()
            count = 0
            start = time.perf_counter()
            for row in engine.filter_rows(
                connection.execute("SELECT id,NULL,NULL,NULL,normalized FROM events"),
                filters,
                matches_fields,
            ):
                digest.update(row[0].to_bytes(8, "little"))
                count += 1
            elapsed = time.perf_counter() - start
            policy.check(force=True)
            results[mode] = dict(
                sampled_process_peak_rss_bytes=policy.peak_rss,
                rows_per_second=round(2 * rows / max(quality + elapsed, 1e-9)),
                quality_seconds=quality,
                filter_seconds=elapsed,
                selected=count,
                digest=digest.hexdigest(),
                states=totals,
                **engine.summary(),
            )
    finally:
        connection.close()
    for key in ("selected", "digest", "states"):
        if not results["python"][key] == results["native"][key] == results["auto"][key]:
            raise ValueError("Column result mismatch: " + key)
    if (
        results["native"]["native_rows"] != 2 * rows
        or results["native"]["selected"] != rows // 2
    ):
        raise ValueError("Native coverage mismatch")
    for result in results.values():
        result.pop("states")
    return dict(rows=rows, scope="Synthetic SQLite column scans only", results=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=100000)
    parser.add_argument("--threads", type=int)
    args = parser.parse_args()
    if args.rows < 1:
        parser.error("Choose a positive row count")
    print(json.dumps(run(args.rows, args.threads), indent=2))
