from pathlib import Path
from uuid import uuid4
from handlers.cli_help import HelpfulParser
from handlers.cli_result import emit_result, status_code
from handlers.case_cli import resolve_case
from handlers.dump_readers import DECODER
from handlers.evidence import file_hash
from handlers.runtime_paths import data_root
from handlers.scenario import CONTRACT, LIMITS, validate_scenario, run_scenario


def dispatch(arguments):
    if not arguments or arguments[0] != "scenario":
        return None
    parser = HelpfulParser(
        prog="totenkahn scenario",
        description="Explain event sequences in an existing evidence case; no remote execution or SIEM alert claim",
    )
    commands = parser.add_subparsers(dest="action", required=True)
    inspect = commands.add_parser(
        "inspect", help="Validate a scenario JSON without reading a case"
    )
    inspect.add_argument("spec", type=Path)
    inspect.add_argument("--json", action="store_true")
    run = commands.add_parser("run", help="Assess and correlate pinned case evidence")
    run.add_argument("case")
    run.add_argument("--spec", type=Path, required=True)
    run.add_argument(
        "--contract",
        type=Path,
        help="Reviewed collection/host/clock declarations; omitted identity remains unknown",
    )
    run.add_argument("--output-dir", type=Path, help="New separate report directory")
    run.add_argument("--json", action="store_true")
    args = parser.parse_args(arguments[1:])
    from handlers.access import local

    local("scenario", args)
    if args.action == "inspect":
        definition = validate_scenario(
            DECODER.decode(args.spec.read_text(encoding="utf-8-sig"))
        )
        result = {
            "status": "passed",
            "contract": CONTRACT,
            "definition": definition,
            "sha256": file_hash(args.spec),
            "limits": LIMITS,
            "scope": "Syntax inspection only; no events evaluated",
        }
    else:
        output = args.output_dir or data_root() / "scenarios" / str(uuid4())
        result = run_scenario(resolve_case(args.case), args.spec, output, args.contract)
        result = {
            **result,
            "report": str(output / "report.json"),
            "html": str(output / "report.html"),
        }
    emit_result(result, "Scenario / " + args.action, json_output=args.json)
    return status_code(result["status"])
