"""Offline inspection of a directory of single-document Sigma rules."""
from collections import Counter, defaultdict
from handlers.rule_schema import PROFILE
import json
import os
from pathlib import Path
from typing import Any

from handlers.rule_contract import CONTRACT_ID, inspect_rule


def _raise(error):
    raise error


def _files(root):
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    for directory, folders, files in os.walk(root, onerror=_raise):
        folders[:] = sorted(f for f in folders if not (Path(directory) / f).is_symlink())
        for name in sorted(files):
            path = Path(directory) / name
            if path.suffix.lower() in (".yaml", ".yml"):
                yield path


def compare_audits(previous, current):
    if not isinstance(previous, dict) or previous.get("format") != "totenkahn-rule-audit-v1":
        raise ValueError("Expected a Totenkahn rule audit v1 baseline")
    rows = previous.get("rules")
    if not isinstance(rows, list) or not rows or not all(
        isinstance(row, dict) and isinstance(row.get("path"), str)
        and row.get("status") in ("passed", "unsupported_rule", "invalid_rule", "error")
        for row in rows
    ):
        raise ValueError("Invalid baseline rule entries")
    old = {row["path"]: row for row in rows}
    if len(old) != len(rows):
        raise ValueError("Duplicate baseline path")
    new = {row["path"]: row for row in current}
    changes = {name: [] for name in (
        "added", "removed", "changed_or_unverified", "newly_supported", "lost_support"
    )}
    for name in sorted(old.keys() | new.keys()):
        if name not in old:
            changes["added"].append(name)
        elif name not in new:
            changes["removed"].append(name)
        elif not old[name].get("sha256") or old[name]["sha256"] != new[name].get("sha256"):
            changes["changed_or_unverified"].append(name)
        elif old[name]["status"] == "passed" and new[name]["status"] != "passed":
            changes["lost_support"].append(name)
        elif old[name]["status"] != "passed" and new[name]["status"] == "passed":
            changes["newly_supported"].append(name)
    return changes


def audit_rules(root, baseline=None, *, strict=False):
    root = Path(root)
    rows = []
    counts = Counter({k: 0 for k in ("passed", "unsupported_rule", "invalid_rule", "error")})
    fields, sources = Counter(), Counter()
    schema_counts = Counter({"passed": 0, "failed": 0, "not_evaluated": 0})
    identifiers = {"id": defaultdict(list), "name": defaultdict(list)}
    warning_count = 0
    schema_fields = Counter()
    info: dict[str, Any]
    for path in _files(root):
        try:
            if path.is_symlink() or not path.is_file():
                raise OSError("Only regular, non-symlink rule files are accepted")
            info = inspect_rule(path)
        except OSError as exc:
            info = {"status": "error", "reason": str(exc)}
        status = info.get("category", info["status"])
        counts[status] += 1
        schema = info.get("schema", {"status": "not_evaluated"})
        schema_counts[schema["status"]] += 1
        warning_count += schema.get("warning_count", 0)
        schema_fields.update({entry["path"].split("[")[0] for entry in schema.get("errors", [])})
        for key, values in identifiers.items():
            if schema.get(key):
                values[schema[key]].append(path.relative_to(root).as_posix())
        if status == "passed":
            fields.update(info["referenced_fields"])
            source = info["logsource"]
            sources[json.dumps({k: source[k] for k in ("product", "service", "category") if k in source}, sort_keys=True)] += 1
        rows.append({
            "path": path.relative_to(root).as_posix(), "status": status,
            "schema": schema,
            **{k: info[k] for k in ("sha256", "location", "reason") if k in info},
        })
    if not rows:
        raise ValueError("No .yml or .yaml rules found")
    duplicates = {key: {k: paths for k, paths in values.items() if len(paths) > 1}
                  for key, values in identifiers.items()}
    schema_ok = schema_counts["passed"] == len(rows) and not any(duplicates.values())
    passed = counts["passed"] == len(rows) and (not strict or schema_ok)
    report: dict[str, Any] = {
        "format": "totenkahn-rule-audit-v1",
        "contract": CONTRACT_ID,
        "status": "passed" if passed else "failed",
        "total": len(rows),
        "counts": dict(counts),
        "compatible_percent": round(100 * counts["passed"] / len(rows), 2),
        "strict": strict,
        "scope": "Local compatibility and independent schema checks. Field and source counts cover compatible rules only.",
        "schema": {"profile": PROFILE, "counts": dict(schema_counts),
                   "warning_count": warning_count, "affected_paths": dict(schema_fields.most_common()),
                   "duplicates": duplicates},
        "referenced_fields": dict(fields.most_common()),
        "logsources": [{"logsource": json.loads(key), "rules": count}
                       for key, count in sources.most_common()],
        "rules": rows,
    }
    if baseline is not None:
        report["comparison"] = compare_audits(
            json.loads(Path(baseline).read_text(encoding="utf-8-sig")), rows
        )
    return report
