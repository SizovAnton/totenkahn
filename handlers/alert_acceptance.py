from reporting import atomic_write
import copy
from pathlib import Path
from handlers.alert_validation import run_alert_validation, save_json


def fixtures():
    spec = {
        "schema_version": 1,
        "run_id": "inert-stage5-control",
        "marker": "TOTENKAHN_ALERT_0123456789",
        "host_id": "stable-host-a",
        "rule_id": "reviewed-query-rule",
        "space": "default",
        "action_start": "2026-12-08T10:00:00Z",
        "action_end": "2026-12-08T10:00:05Z",
        "observation_deadline": "2026-12-08T10:05:00Z",
        "collected_at": "2026-12-08T10:06:00Z",
        "action_succeeded": True,
        "scope_reviewed": True,
        "rule_execution_reviewed": True,
    }
    event = {
        "_index": ".ds-logs-endpoint.events.process-fixture",
        "_id": "event-a",
        "fields": {
            "@timestamp": ["2026-12-08T10:00:02Z"],
            "host.id": ["stable-host-a"],
            "process.command_line": ["cmd.exe /d /c echo " + spec["marker"]],
            "event.dataset": ["endpoint.events.process"],
        },
    }
    alert = {
        "_index": ".internal.alerts-security.alerts-default-000001",
        "_id": "alert-a",
        "fields": {
            "@timestamp": ["2026-12-08T10:01:00Z"],
            "host.id": ["stable-host-a"],
            "event.kind": ["signal"],
            "kibana.alert.rule.rule_id": [spec["rule_id"]],
            "kibana.alert.rule.type": ["query"],
            "kibana.alert.original_time": ["2026-12-08T10:00:02Z"],
            "kibana.alert.ancestors.id": [event["_id"]],
            "kibana.alert.ancestors.index": [event["_index"]],
        },
    }
    return spec, response([event]), response([alert])


def response(rows):
    return {
        "timed_out": False,
        "_shards": {"total": 1, "successful": 1, "failed": 0},
        "hits": {"total": {"value": len(rows), "relation": "eq"}, "hits": rows},
    }


def controls():
    base = fixtures()
    result = [("confirmed", base, "alert_confirmed")]
    for name in (
        "absent",
        "wrong-rule",
        "wrong-host",
        "wrong-source",
        "late",
        "truncated",
        "api-denied",
        "pending",
        "ambiguous-ancestry",
        "missing-telemetry",
        "action-failed",
    ):
        spec, events, alerts = copy.deepcopy(base)
        fields = alerts["hits"]["hits"][0]["fields"]
        expected = "alert_not_found_in_selection"
        if name == "absent":
            alerts = response([])
        elif name == "wrong-rule":
            fields["kibana.alert.rule.rule_id"] = ["another-rule"]
        elif name == "wrong-host":
            fields["host.id"] = ["another-host"]
        elif name == "wrong-source":
            fields["kibana.alert.ancestors.id"] = ["another-event"]
        elif name == "late":
            fields["@timestamp"] = ["2026-12-08T10:05:01Z"]
        else:
            expected = "insufficient_data"
            if name == "truncated":
                alerts = response([])
                alerts["hits"]["total"]["value"] = 2
            elif name == "api-denied":
                alerts = {"error": {"type": "security_exception"}, "status": 403}
            elif name == "pending":
                alerts = response([])
                spec["collected_at"] = "2026-12-08T10:02:00Z"
            elif name == "ambiguous-ancestry":
                fields["kibana.alert.ancestors.id"] = ["event-a", "event-b"]
                fields["kibana.alert.ancestors.index"] = ["index-a", "index-b"]
            elif name == "missing-telemetry":
                events = response([])
            elif name == "action-failed":
                spec["action_succeeded"] = False
        result.append((name, (spec, events, alerts), expected))
    return result


def run_alert_acceptance(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    checks = []
    for name, inputs, expected in controls():
        folder = output / name
        folder.mkdir()
        paths = [
            folder / filename
            for filename in ("contract.json", "events.json", "alerts.json")
        ]
        for path, data in zip(paths, inputs):
            save_json(path, data)
        report = run_alert_validation(
            paths[0], paths[1], paths[2], folder / "verification"
        )
        checks.append(
            {
                "name": name,
                "status": "passed" if report["outcome"] == expected else "failed",
                "expected": expected,
                "actual": report["outcome"],
                "report": name + "/verification/report.json",
            }
        )
    result = {
        "status": (
            "passed" if all(c["status"] == "passed" for c in checks) else "failed"
        ),
        "scope": "Synthetic offline alert contract controls; no real Elastic alert or action executed",
        "checks": checks,
    }
    atomic_write.write_json(output / "report.json", result, newline=False)
    return result
