from pathlib import Path
from handlers.cli_help import HelpfulParser
from handlers.cli_result import emit_result, status_code
from handlers.rule_contract import compatibility_matrix, inspect_rule


def dispatch(arguments):
    if not arguments or arguments[0] != "rule":
        return None

    parser = HelpfulParser(
        prog="totenkahn rule",
        description="Inspect rule compatibility before evaluating evidence; no collection or execution",
    )
    commands = parser.add_subparsers(dest="action", required=True)
    inspect = commands.add_parser(
        "inspect", help="Validate a YAML rule and list referenced/unused blocks"
    )
    inspect.add_argument("path", type=Path)
    inspect.add_argument("--json", action="store_true")
    matrix = commands.add_parser(
        "support", help="Show the supported single-event Sigma contract"
    )
    matrix.add_argument("--json", action="store_true")
    args = parser.parse_args(arguments[1:])
    from handlers.access import local

    local("rule", args)
    result = (
        inspect_rule(args.path)
        if args.action == "inspect"
        else {"status": "passed", **compatibility_matrix()}
    )
    emit_result(result, "Rule / " + args.action, json_output=args.json)
    return status_code(result["status"])
