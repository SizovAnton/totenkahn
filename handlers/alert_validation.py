from reporting.security import STATIC_POLICY
import hashlib
import json
import re
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any

from handlers.dump_readers import DECODER
from reporting.dump_report import STYLE
from reporting.html_report import render_value

CONTRACT = "elastic-query-alert-v1"
MAX_BYTES = 32 * 1024 * 1024
MAX_HITS = 10000


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("An explicit timezone-qualified timestamp is required")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("Timestamp timezone is required")
    return result


def scalar(document, field):
    fields = document.get("fields")
    if isinstance(fields, dict):
        value = fields.get(field)
    else:
        source = document.get("_source", {})
        value = source.get(field) if isinstance(source, dict) else None
        if value is None:
            value = source
            for key in field.split("."):
                value = value.get(key) if isinstance(value, dict) else None
    if isinstance(value, list):
        return value[0] if len(value) == 1 else None
    return value


def validate_contract(spec):
    required = {
        "schema_version",
        "run_id",
        "marker",
        "host_id",
        "rule_id",
        "space",
        "action_start",
        "action_end",
        "observation_deadline",
        "collected_at",
        "action_succeeded",
        "scope_reviewed",
        "rule_execution_reviewed",
    }
    if (
        not isinstance(spec, dict)
        or set(spec) != required
        or type(spec["schema_version"]) is not int
        or spec["schema_version"] != 1
    ):
        raise ValueError(
            "Expected the exact version-1 alert validation contract fields"
        )
    for key in ("run_id", "marker", "host_id", "rule_id", "space"):
        if (
            not isinstance(spec[key], str)
            or not spec[key].strip()
            or len(spec[key]) > 256
        ):
            raise ValueError(f"Invalid {key}")
    if len(spec["marker"]) < 16 or any(c.isspace() for c in spec["marker"]):
        raise ValueError(
            "Use a unique marker of at least 16 characters, without whitespace"
        )
    if not all(c.isalnum() or c in "_-" for c in spec["space"]):
        raise ValueError("Invalid Elastic space ID")
    for key in ("action_succeeded", "scope_reviewed", "rule_execution_reviewed"):
        if type(spec[key]) is not bool:
            raise ValueError(f"{key} must be a boolean")
    start, end, deadline, collected = [
        timestamp(spec[key])
        for key in (
            "action_start",
            "action_end",
            "observation_deadline",
            "collected_at",
        )
    ]
    if not start <= end <= deadline or collected < start:
        raise ValueError("Invalid action/observation time order")
    if (deadline - start).total_seconds() > 86400:
        raise ValueError("Observation window exceeds the 24-hour contract limit")
    return spec


def search_hits(response, label):
    issues = []
    if not isinstance(response, dict):
        raise ValueError(f"{label}: expected a raw Elasticsearch search response")
    if "error" in response:
        return [], [f"{label}: API error; no absence conclusion is possible"]
    hits = response.get("hits", {})
    rows = hits.get("hits") if isinstance(hits, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"{label}: hits.hits must be an array of documents")
    if len(rows) > MAX_HITS:
        raise ValueError(
            f"{label}: more than {MAX_HITS} hits; narrow the run selection"
        )
    total = hits.get("total", {})
    if (
        not isinstance(total, dict)
        or total.get("relation") != "eq"
        or type(total.get("value")) is not int
        or total["value"] != len(rows)
    ):
        issues.append(f"{label}: total is missing, approximate or truncated")
    shards = response.get("_shards", {})
    if (
        not isinstance(shards, dict)
        or type(shards.get("total")) is not int
        or shards["total"] < 1
        or shards.get("failed") != 0
        or shards.get("successful") != shards["total"]
    ):
        issues.append(f"{label}: shard coverage is not complete")
    if (
        response.get("timed_out") is not False
        or response.get("terminated_early") is True
    ):
        issues.append(f"{label}: timed out, early terminated or timeout status missing")
    if (
        "_clusters" in response
        or response.get("is_partial") is True
        or response.get("is_running") is True
    ):
        issues.append(
            f"{label}: cross-cluster or unfinished async search is outside this contract"
        )
    keys = [(row.get("_index"), row.get("_id")) for row in rows]
    if any(
        not isinstance(i, str) or not i or not isinstance(d, str) or not d
        for i, d in keys
    ):
        issues.append(f"{label}: document index/ID missing")
    if len({repr(key) for key in keys}) != len(keys):
        issues.append(f"{label}: repeated document identity; occurrences are retained")
    return rows, issues


def in_window(value, start, end):
    try:
        return start <= timestamp(value) <= end
    except (ValueError, TypeError):
        return False


def ancestors(document):
    fields = document.get("fields")
    if isinstance(fields, dict):
        grouped = fields.get("kibana.alert.ancestors")
        if grouped is not None and (
            "kibana.alert.ancestors.index" in fields or "kibana.alert.ancestors.id" in fields
        ):
            return []
        if isinstance(grouped, list) and all(isinstance(a, dict) for a in grouped):
            return [
                (scalar({"fields": a}, "index"), scalar({"fields": a}, "id"))
                for a in grouped
            ]
        indices = fields.get("kibana.alert.ancestors.index")
        ids = fields.get("kibana.alert.ancestors.id")
        if (
            isinstance(indices, list)
            and isinstance(ids, list)
            and len(indices) == len(ids) == 1
        ):
            return [(indices[0], ids[0])]
        return []
    source = document.get("_source", {})
    value = source.get("kibana.alert.ancestors") if isinstance(source, dict) else None
    if value is None:
        value = scalar(document, "kibana.alert.ancestors")
    if isinstance(value, dict):
        value = [value]
    if isinstance(value, list) and all(isinstance(a, dict) for a in value):
        return [(a.get("index"), a.get("id")) for a in value]
    return []


def process_start(document):
    fields = document.get("fields")
    source = document.get("_source", {})
    for key in ("event.type", "event.action"):
        if isinstance(fields, dict):
            supplied = key in fields
        else:
            nested = source.get("event") if isinstance(source, dict) else None
            supplied = (isinstance(source, dict) and key in source) or (
                isinstance(nested, dict) and key.split(".")[1] in nested
            )
        if supplied and scalar(document, key) != "start":
            return False
    return True


def evaluate_alerts(spec, events_response, alerts_response):
    validate_contract(spec)
    events, issues = search_hits(events_response, "events")
    alerts, alert_issues = search_hits(alerts_response, "alerts")
    issues.extend(alert_issues)
    start = timestamp(spec["action_start"])
    end = timestamp(spec["action_end"])
    deadline = timestamp(spec["observation_deadline"])
    collected = timestamp(spec["collected_at"])
    if not spec["action_succeeded"]:
        issues.append("Controlled action success was not declared")
    if not spec["scope_reviewed"]:
        issues.append("Query scope/permissions were not reviewed")
    if not spec["rule_execution_reviewed"]:
        issues.append("Rule execution health and schedule coverage were not reviewed")
    if collected < deadline:
        issues.append("Observation deadline has not elapsed")
    event_checks = []
    candidates = []
    for position, event in enumerate(events, 1):
        command = scalar(event, "process.command_line")
        checks = {
            "host_id": scalar(event, "host.id") == spec["host_id"],
            "marker": isinstance(command, str)
            and re.search(
                r"(?:^|[\s\"'])" + re.escape(spec["marker"]) + r"(?=$|[\s\"'])", command
            )
            is not None,
            "process_start": process_start(event),
            "action_time": in_window(scalar(event, "@timestamp"), start, end),
            "process_event": scalar(event, "event.dataset")
            == "endpoint.events.process",
            "source_identity": isinstance(event.get("_id"), str)
            and bool(event.get("_id"))
            and isinstance(event.get("_index"), str)
            and bool(event.get("_index")),
        }
        event_checks.append(
            {
                "row": position,
                "index": event.get("_index"),
                "id": event.get("_id"),
                "checks": checks,
            }
        )
        if all(checks.values()):
            candidates.append(event)
    if len(candidates) != 1:
        issues.append(f"Expected one unambiguous action event; found {len(candidates)}")
    alert_checks = []
    witnesses = []
    for position, alert in enumerate(alerts, 1):
        if (
            not isinstance(alert.get("_id"), str)
            or not alert.get("_id")
            or not isinstance(alert.get("_index"), str)
            or not alert.get("_index")
        ):
            issues.append(f"Alert row {position}: document identity missing")
        links = ancestors(alert)
        critical = (
            "host.id",
            "kibana.alert.rule.rule_id",
            "kibana.alert.rule.type",
            "kibana.alert.original_time",
            "@timestamp",
            "event.kind",
        )
        if any(scalar(alert, key) is None for key in critical):
            issues.append(
                f"Alert row {position}: required fields are missing or ambiguous"
            )
        if (
            scalar(alert, "kibana.alert.rule.rule_id") == spec["rule_id"]
            and scalar(alert, "kibana.alert.rule.type") != "query"
        ):
            issues.append(
                f"Alert row {position}: only custom query rules are supported"
            )
        for key in ("@timestamp", "kibana.alert.original_time"):
            try:
                timestamp(scalar(alert, key))
            except (ValueError, TypeError):
                issues.append(f"Alert row {position}: invalid {key}")
        event = candidates[0] if len(candidates) == 1 else None
        index = alert.get("_index")
        checks = {
            "alert_index": isinstance(index, str)
            and index.startswith(f".internal.alerts-security.alerts-{spec['space']}-"),
            "alert_id": isinstance(alert.get("_id"), str) and bool(alert.get("_id")),
            "kind": scalar(alert, "event.kind") == "signal",
            "rule_id": scalar(alert, "kibana.alert.rule.rule_id") == spec["rule_id"],
            "rule_type": scalar(alert, "kibana.alert.rule.type") == "query",
            "host_id": scalar(alert, "host.id") == spec["host_id"],
            "original_time": event is not None
            and in_window(
                scalar(alert, "kibana.alert.original_time"),
                timestamp(scalar(event, "@timestamp")),
                timestamp(scalar(event, "@timestamp")),
            ),
            "alert_time": in_window(
                scalar(alert, "@timestamp"), start, min(deadline, collected)
            ),
            "source_link": event is not None
            and (event.get("_index"), event.get("_id")) in links,
        }
        alert_checks.append(
            {
                "row": position,
                "index": index,
                "id": alert.get("_id"),
                "checks": checks,
                "ancestors": links,
            }
        )
        if all(checks.values()):
            witnesses.append(
                {
                    "event": event_checks[
                        [i for i, e in enumerate(events) if e is event][0]
                    ],
                    "alert": alert_checks[-1],
                }
            )
        elif checks["rule_id"] and checks["host_id"] and not links:
            issues.append(
                f"Alert row {position}: ancestry is absent or ambiguous; arrays are not paired by position"
            )
    if witnesses and spec["action_succeeded"]:
        outcome = "alert_confirmed"
        status = "passed_with_warnings" if issues else "passed"
        reason = "The selected query-rule alert references the exact host process event carrying the unique run marker."
    elif issues:
        outcome, status = "insufficient_data", "needs_verification"
        reason = "An alert cannot be confirmed or excluded from the supplied evidence."
    else:
        outcome, status = "alert_not_found_in_selection", "failed"
        reason = "No qualifying alert was found in the complete reviewed selection after the declared observation deadline."
    return {
        "schema_version": 1,
        "contract": CONTRACT,
        "status": status,
        "outcome": outcome,
        "reason": reason,
        "run_id": spec["run_id"],
        "counts": {
            "events": len(events),
            "action_events": len(candidates),
            "alerts": len(alerts),
            "confirmed_links": len(witnesses),
        },
        "issues": issues,
        "chain": witnesses,
        "event_checks": event_checks,
        "alert_checks": alert_checks,
        "scope": "Saved Elastic 8.x custom-query alert evidence; not endpoint prevention or universal detection effectiveness",
        "limitations": [
            "Action success, query scope, host clock alignment and rule execution review are operator declarations, not independently authenticated.",
            "A negative result applies only to the supplied selection and observation window.",
            "Hashes establish snapshot integrity, not publisher or Elasticsearch authenticity.",
        ],
    }


def save_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def run_alert_validation(contract_path, events_path, alerts_path, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    originals = output / "originals"
    originals.mkdir()
    provenance = {}
    result: dict[str, Any] = {
        "status": "error",
        "outcome": "not_evaluated",
        "contract": CONTRACT,
    }
    try:
        values = []
        for name, path in [
            ("contract.json", contract_path),
            ("events.json", events_path),
            ("alerts.json", alerts_path),
        ]:
            path = Path(path)
            with path.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError(f"{name} exceeds the 32 MiB input limit")
            (originals / name).write_bytes(raw)
            provenance[name] = {
                "original_path": str(path.resolve()),
                "stored": "originals/" + name,
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
            try:
                values.append(DECODER.decode(raw.decode("utf-8-sig")))
            except ValueError as exc:
                if b'"""' in raw:
                    raise ValueError(f"{name}: Kibana triple quotes detected. Export the original JSON response without Console formatting.") from exc
                raise ValueError(f"{name}: invalid JSON ({type(exc).__name__})") from exc
        result = evaluate_alerts(*values)
    except (ValueError, TypeError, KeyError, OSError, UnicodeError) as exc:
        result.update(
            status="error",
            outcome="not_evaluated",
            reason=str(exc),
            error_type=type(exc).__name__,
        )
    except KeyboardInterrupt:
        result.update(
            status="interrupted",
            outcome="not_evaluated",
            reason="Validation interrupted",
        )
    result["provenance"] = provenance
    save_json(output / "report.json", result)
    links = " ".join(
        f'<a href="originals/{name}">{escape(name)}</a>' for name in provenance
    )
    (output / "report.html").write_text(
        '<!doctype html><meta charset="utf-8">' + STATIC_POLICY + '<title>Alert validation</title><style>'
        + STYLE
        + "</style><h1>Actual alert validation</h1><p>"
        + escape(str(result.get("reason", "")))
        + "</p><p>Reviewed action → marker event → exact source reference → rule alert</p><p>"
        + links
        + "</p>"
        + render_value(result),
        encoding="utf-8",
    )
    return result
