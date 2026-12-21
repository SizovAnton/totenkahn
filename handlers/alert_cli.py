from pathlib import Path
from uuid import uuid4

from handlers.alert_validation import run_alert_validation
from handlers.cli_help import HelpfulParser
from handlers.cli_result import emit_result, status_code
from handlers.runtime_paths import data_root


def dispatch(arguments):
    if not arguments or arguments[0] != "alert":
        return None
    parser = HelpfulParser(
        prog="totenkahn alert",
        description="Verify an actual Elastic query-rule alert against a controlled action and its source event",
    )
    commands = parser.add_subparsers(dest="action", required=True)
    verify = commands.add_parser(
        "verify", help="Read saved API responses; no network calls or endpoint actions"
    )
    verify.add_argument(
        "--contract",
        type=Path,
        required=True,
        help="Reviewed run, identity, time and collection declarations",
    )
    verify.add_argument(
        "--events",
        type=Path,
        required=True,
        help="Original process-event search response including hits.total and shard metadata",
    )
    verify.add_argument(
        "--alerts",
        type=Path,
        required=True,
        help="Original alert search response, including ancestry fields",
    )
    verify.add_argument(
        "--output-dir",
        type=Path,
        help="New report directory; never overwrite existing evidence",
    )
    verify.add_argument("--json", action="store_true")
    args = parser.parse_args(arguments[1:])
    from handlers.access import local

    local("alert", args)
    output = args.output_dir or data_root() / "alert-validation" / str(uuid4())
    result = run_alert_validation(args.contract, args.events, args.alerts, output)
    emit_result(
        {
            **result,
            "report": str(output / "report.json"),
            "html": str(output / "report.html"),
        },
        "Actual alert / verification",
        json_output=args.json,
    )
    return status_code(result["status"])
