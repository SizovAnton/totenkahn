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
    audit = commands.add_parser("audit", help="Inspect a rule directory recursively")
    audit.add_argument("--rules-dir", type=Path, required=True)
    audit.add_argument("--baseline", type=Path, help="Prior rule audit JSON")
    audit.add_argument("--json", action="store_true")
    for command in (inspect, audit):
        command.add_argument("--strict", action="store_true",
                             help="Also require schema compliance and unique repository IDs and names")
    matrix = commands.add_parser(
        "support", help="Show the supported single-event Sigma contract"
    )
    matrix.add_argument("--json", action="store_true")
    args = parser.parse_args(arguments[1:])
    from handlers.access import local

    local("rule", args)
    if args.action == "audit":
        from handlers.rule_audit import audit_rules
        result = audit_rules(args.rules_dir, args.baseline, strict=args.strict)
    elif args.action == "inspect":
        result = inspect_rule(args.path)
        result["compatibility"] = result["status"]
        if args.strict and result["status"] == "passed" and result["schema"]["status"] != "passed":
            result.update(status="failed", reason="Schema validation failed")
    else:
        result = {"status": "passed", **compatibility_matrix()}
    emit_result(result, "Rule / " + args.action, json_output=args.json)
    return status_code(result["status"])
