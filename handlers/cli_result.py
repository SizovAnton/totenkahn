import sys
import json
from typing import Any

STATUS_CODES = {
    "passed": 0,
    "completed": 0,
    "passed_with_warnings": 0,
    "blocked": 1,
    "error": 2,
    "failed": 2,
    "needs_verification": 3,
    "needs_action": 3,
    "interrupted": 130,
}


def emit_result(payload, title, *, json_output=False):
    try:
        from displaying.results import emit_result as render_result
    except ModuleNotFoundError as exc:
        if exc.name != "rich" and not (exc.name or "").startswith("rich."):
            raise

        print(json.dumps(payload, ensure_ascii=False, indent=2), flush=True)

        return

    render_result(payload, title, json_output=json_output)


def status_code(status):
    return STATUS_CODES.get(status, 2)


def error_payload(exc):
    import errno
    import subprocess

    payload: dict[str, Any] = {
        "status": "error",
        "error_type": type(exc).__name__,
        "reason": str(exc),
        "category": "operation_failed_cause_not_confirmed",
        "next_action": "Review the reported reason and command arguments; preserve available diagnostics before retrying.",
    }

    from handlers.rule_contract import RuleValidationError
    from handlers.fleet_transport import ExchangeDenied

    if isinstance(exc, RuleValidationError):
        payload.update(
            category=exc.category,
            location=exc.location,
            next_action="Run totenkahn rule inspect RULE.yaml and rule support; correct the rule before evaluating evidence.",
        )
    elif isinstance(exc, FileNotFoundError):
        payload.update(
            category="path_not_found",
            next_action=(
                'Check the file or executable path and current directory. For a release, extract '
                'the complete verified package; do not copy only the executable.'
            ),
        )
    elif isinstance(exc, FileExistsError):
        payload.update(
            category="destination_exists",
            next_action="Choose a new output directory or inspect the existing result. Do not overwrite evidence.",
        )
    elif isinstance(exc, (NotADirectoryError, IsADirectoryError)):
        payload.update(
            category="wrong_path_type",
            next_action="Check whether this argument requires a file or a directory and correct the path.",
        )
    elif isinstance(exc, ExchangeDenied):
        payload.update(
            category="controller_denied",
            next_action=(
                'Check registration, revocation, pairing, clock and controller audit. Resolve the'
                ' denial before retrying.'
            ),
        )
    elif isinstance(exc, PermissionError):
        payload.update(
            category="access_denied",
            next_action=(
                'Check account permissions, file locks and applicable policy diagnostics. Access '
                'denied alone does not establish antivirus interference; do not disable '
                'protection.'
            ),
        )
    elif isinstance(exc, subprocess.TimeoutExpired):
        payload.update(
            category="timeout",
            next_action=(
                'Inspect the saved subprocess logs and connectivity or readiness checks before '
                'retrying. Increase a timeout only after identifying the cause.'
            ),
        )
    elif isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        payload.update(
            category="storage_full",
            next_action=(
                'Choose a location with sufficient free space. Preserve existing evidence and '
                'incomplete-run diagnostics.'
            ),
        )
    elif isinstance(exc, ModuleNotFoundError):
        payload.update(
            category="missing_python_module",
            next_action=(
                'Use the complete verified executable distribution. For source development, check'
                ' the documented environment dependencies.'
            ),
        )

    if isinstance(exc, OSError):
        payload.update(errno=exc.errno, winerror=getattr(exc, "winerror", None))

        for key in ("filename", "filename2"):
            value = getattr(exc, key, None)

            if value is not None:
                payload[key] = str(value)

    for key in ("file_operation", "rollback_error"):
        if hasattr(exc, key):
            payload[key] = getattr(exc, key)

    return payload


def run_cli(entry):
    try:
        result = entry()

        if type(result) is int:
            return result

        if isinstance(result, dict) and "status" in result:
            return status_code(result["status"])

        return 0
    except KeyboardInterrupt:
        emit_result(
            {
                "status": "interrupted",
                "reason": "Operation interrupted; inspect retained journals and evidence",
            },
            "Operation interrupted",
            json_output="--json" in sys.argv or "--atomic-plan" in sys.argv,
        )

        return 130
    except Exception as exc:
        emit_result(
            error_payload(exc),
            "Operation failed",
            json_output="--json" in sys.argv or "--atomic-plan" in sys.argv,
        )

        return 2
