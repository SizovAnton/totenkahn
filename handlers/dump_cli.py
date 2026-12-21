from handlers.cli_help import HelpfulParser
from handlers.workload import Workload, participation, seconds
from handlers.resource_budget import ResourceLimitError
from displaying.results import emit_result
from handlers.tabular_input import ENCODINGS
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from uuid import uuid4
from handlers.evidence import (
    PROFILES,
    preview_source,
    import_dump,
    inspect_dataset,
    verify_dataset,
    list_issues,
)
from handlers.runtime_paths import data_root
from handlers.evidence_selection import create_selection, validate_filters
from handlers.dump_analysis import analyze_dump
from handlers.dump_readers import DECODER


def resolve_dataset(value):
    path = Path(value)

    if path.exists():
        return path

    if not re.fullmatch("[A-Za-z0-9_-]{1,80}", value):
        raise ValueError("Use an existing dataset path or a dataset name from dump list")

    return data_root() / "evidence" / value


def resolve_selection(value):
    path = Path(value)

    if path.is_dir():
        return path

    if not re.fullmatch("[A-Za-z0-9_-]{1,80}", value):
        raise ValueError("Use a saved selection path or name")

    return data_root() / "selections" / value


def add_analysis_filters(parser):
    for name in (
        "host",
        "event-type",
        "channel",
        "provider",
        "source",
        "text",
        "start",
        "end",
    ):
        parser.add_argument("--" + name)

    parser.add_argument("--row", type=int, action="append", default=[])
    parser.add_argument("--field", action="append", default=[], metavar="/PATH=VALUE")
    parser.add_argument(
        "--filters",
        type=Path,
        help="JSON filter object; paths are JSON pointers",
    )


def analysis_filters(args):
    value = (
        DECODER.decode(args.filters.read_text(encoding="utf-8-sig")) if args.filters else {}
    )

    if not isinstance(value, dict):
        raise ValueError("Filters must be a JSON object")

    for key in (
        "host",
        "event_type",
        "channel",
        "provider",
        "source",
        "text",
        "start",
        "end",
    ):
        item = getattr(args, key)

        if item is not None:
            if key in value:
                raise ValueError("Filter specified both in JSON and CLI: " + key)

            value[key] = item

    if args.row:
        if "rows" in value:
            raise ValueError("rows specified twice")

        value["rows"] = args.row

    if args.field:
        if "fields" in value:
            raise ValueError("fields specified twice")

        fields = []

        for expression in args.field:
            path, separator, expected = expression.partition("=")

            if not separator:
                raise ValueError("--field requires /PATH=VALUE")

            fields.append({"path": path, "op": "text_equals", "value": expected})

        value["fields"] = fields

    return validate_filters(value)


def _add_resource_options(incoming, select, analyze):
    for command in (incoming, select, analyze):
        command.add_argument(
            "--engine",
            choices=("auto", "python", "native"),
            default="auto",
            help="Column engine for import quality or field filters. Unsupported values use Python. Sigma decisions use Python.",
        )
        command.add_argument(
            "--threads",
            type=int,
            help="Maximum native threads per batch (1-64, production auto up to 8)",
        )
        command.add_argument(
            "--resource-profile",
            choices=("production", "lab"),
            default="production",
            help="Resource scheduling only. Lab has no default time or RSS quota. Emergency safeguards remain active.",
        )
        command.add_argument(
            "--strategy",
            choices=("auto", "performance", "custom"),
            default="auto",
            help="Adaptive scheduling, throughput preference, or explicit budgets",
        )
        command.add_argument(
            "--shared-rss-mib",
            type=int,
            help="Stop this job when the combined sampled RSS of registered dump processes in this data directory reaches the budget (MiB)",
        )
        command.add_argument(
            "--max-output-mib",
            type=int,
            help="Sampled output directory size budget (MiB)",
        )
        command.add_argument(
            "--max-rss-mib", type=int, help="Stop at sampled process RSS (MiB)"
        )
        command.add_argument(
            "--min-free-mib",
            type=int,
            help="Keep free space on the output volume (MiB, safety floor 32)",
        )
        command.add_argument(
            "--time-budget",
            type=seconds,
            help="Cooperative work deadline, e.g. 45m or 2h",
        )
        command.add_argument(
            "-v",
            "--verbose",
            action="count",
            default=0,
            help="Scheduling decisions, -vv includes sampled metrics",
        )


def _build_parser():
    parser = HelpfulParser(
        prog="totenkahn dump",
        description="Import and inspect saved evidence without Atomic or SIEM access",
    )
    commands = parser.add_subparsers(dest="action", required=True)
    preview = commands.add_parser("preview")
    preview.add_argument("source", type=Path)
    preview.add_argument("--profile")
    preview.add_argument("--limit", type=int, default=5)
    preview.add_argument("--json", action="store_true")
    incoming = commands.add_parser("import")
    incoming.add_argument("source", type=Path)
    incoming.add_argument(
        "--profile",
        help="Profile ID from dump profiles or an explicit mapping JSON file",
    )
    incoming.add_argument(
        "--name",
        help="Dataset name under the private evidence directory",
    )
    incoming.add_argument("--output-dir", type=Path, help="New external dataset directory")
    incoming.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="EVTX decoding timeout per file in seconds",
    )
    incoming.add_argument(
        "--max-records",
        type=int,
        help="Stop before processing more than this many records; retain incomplete evidence",
    )
    incoming.add_argument(
        "--max-source-mib",
        type=int,
        help="Cumulative source-byte budget, checked before each file copy; not an output disk quota",
    )
    incoming.add_argument("--json", action="store_true")

    for input_parser in (incoming, preview):
        input_parser.add_argument("--encoding", choices=ENCODINGS, default="utf-8-sig")
        input_parser.add_argument("--delimiter")
        input_parser.add_argument("--null-value")
        input_parser.add_argument("--max-expanded-mib", type=int, default=1024)

    recover = commands.add_parser(
        "recover", help="Reindex verified retained originals into a new dataset"
    )
    recover.add_argument("dataset")
    recover.add_argument("--output-dir", type=Path, required=True)
    recover.add_argument("--timeout", type=int, default=600)
    recover.add_argument("--json", action="store_true")

    commands.add_parser("profiles").add_argument("--json", action="store_true")
    commands.add_parser("list").add_argument("--json", action="store_true")

    for action in ("summary", "search", "show", "verify", "issues"):
        sub = commands.add_parser(action)
        sub.add_argument("dataset")
        sub.add_argument("--json", action="store_true")

        if action == "show":
            sub.add_argument("--row", type=int, required=True)

        if action == "issues":
            sub.add_argument("--limit", type=int, default=50)
            sub.add_argument("--after", type=int, default=0)

        if action == "search":
            sub.add_argument("--host")
            sub.add_argument("--event-type")
            sub.add_argument("--text")
            sub.add_argument("--start")
            sub.add_argument("--end")
            sub.add_argument("--limit", type=int, default=50)
            sub.add_argument("--after", type=int, default=0)

    select = commands.add_parser("select")
    select.add_argument("dataset")
    select.add_argument("--name")
    select.add_argument("--output-dir", type=Path)
    select.add_argument("--json", action="store_true")
    add_analysis_filters(select)
    commands.add_parser("selections").add_argument("--json", action="store_true")
    explain = commands.add_parser(
        "explain",
        help="Show one original row from a saved analysis without running the rule again",
    )
    explain.add_argument("analysis", type=Path)
    explain.add_argument("--rule-number", type=int, default=1)
    explain.add_argument("--row", type=int, required=True)
    explain.add_argument("--json", action="store_true")
    analyze = commands.add_parser("analyze")
    analyze.add_argument(
        "--report-level",
        choices=("full", "summary", "matches"),
        default="full",
        help="HTML detail: all rows (default), totals only, or matches and insufficient data. All decisions are retained.",
    )
    analyze.add_argument(
        "--estimate",
        action="store_true",
        help="Measure a temporary first-100-row sample before full analysis",
    )
    analyze.add_argument("dataset")
    rules = analyze.add_mutually_exclusive_group(required=True)
    rules.add_argument("--rule", type=Path)
    rules.add_argument("--rules-dir", type=Path)
    analyze.add_argument(
        "--preflight",
        action="store_true",
        help="Check source and field suitability without evaluating matches",
    )
    analyze.add_argument("--selection")
    analyze.add_argument("--mapping", type=Path)
    analyze.add_argument("--output-dir", type=Path)
    analyze.add_argument("--json", action="store_true")
    add_analysis_filters(analyze)
    _add_resource_options(incoming, select, analyze)
    return parser


def dispatch(project, arguments):
    if not arguments or arguments[0] != "dump":
        return None

    parser = _build_parser()
    args = parser.parse_args(arguments[1:])
    from handlers.access import local

    local("dump", args)
    if hasattr(args, "engine"):
        from handlers.columns import Columns

        try:
            registry = data_root() / "workloads"
            workload = Workload(
                args.resource_profile,
                args.strategy,
                args.threads,
                args.max_rss_mib,
                args.min_free_mib,
                args.time_budget,
                args.verbose,
                registry,
                args.max_output_mib,
                args.shared_rss_mib,
            )
            columns = Columns(args.engine, args.threads, workload)
        except ValueError as exc:
            parser.error(str(exc))
        with participation(registry):
            try:
                return execute(project, parser, args, columns)
            except ResourceLimitError as error:
                emit_result(
                    {
                        "status": "needs_verification",
                        "reason": str(error),
                        "coverage": "incomplete",
                        "resources": workload.summary(),
                    },
                    "Resource stop",
                    json_output=args.json,
                )
                return 3
    return execute(project, parser, args, None)


def verification_result(dataset) -> dict:
    result = dict(verify_dataset(dataset))
    if result["status"] == "passed" and result["dataset_status"] == "partial":
        result.update(
            status="needs_verification",
            reason="Local integrity verified. Rejected records limit coverage.",
        )
    return result


def _progress(message):
    print(message, file=sys.stderr, flush=True)


def _dataset_result(report, output, *, recovered):
    keys = (
        ("status", "counts", "recovery", "limitations")
        if recovered
        else ("status", "dataset_id", "counts", "quality")
    )
    keys += ("reason", "errors", "persistence_error", "resource_limit", "coverage")
    result = {key: report[key] for key in keys if key in report}
    directory = output.resolve()
    result["dataset"] = str(directory)
    if not recovered:
        result["manifest"] = str(directory / "manifest.json")
    result["report"] = str(directory / "report.html")
    return result


def _explain_decision(args):
    from handlers.dump_analysis import explain_row
    from reporting.explanation import explain_evaluation

    record = explain_row(args.analysis, args.rule_number, args.row)
    view = {
        key: record[key]
        for key in ("row_id", "status", "reason", "engine_result_provisional")
    }
    if record["engine_evaluation"] is not None:
        view["explanation"] = explain_evaluation(record["engine_evaluation"])["summary"]
    emit_result(
        {"status": "passed", "record": record},
        "Saved decision",
        json_output=args.json,
        human_payload={"status": "passed", "decision": view},
    )
    return 0


def _recover_dataset(project, parser, args):
    from handlers.evidence_recovery import recover_dump

    report = recover_dump(
        project,
        resolve_dataset(args.dataset),
        args.output_dir,
        timeout=args.timeout,
        progress=_progress,
    )
    return _dataset_result(report, args.output_dir, recovered=True)


def _import_dataset(project, parser, args, columns, reader_options):
    if args.name and args.output_dir:
        parser.error("--name and --output-dir are mutually exclusive")

    name = (
        args.name or datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid4().hex[:8]
    )

    if not re.fullmatch("[A-Za-z0-9_-]{1,80}", name):
        parser.error(
            "Dataset name must contain 1..80 letters, digits, underscores or hyphens"
        )

    output = args.output_dir or data_root() / "evidence" / name
    report = import_dump(
        project,
        args.source,
        output,
        profile=args.profile,
        reader_options=reader_options,
        timeout=args.timeout,
        max_records=args.max_records,
        columns=columns,
        max_source_mib=args.max_source_mib,
        progress=_progress,
    )
    return _dataset_result(report, output, recovered=False)


def _analyze_dataset(project, parser, args, columns):
    output = args.output_dir or data_root() / "reports" / ("dump-" + uuid4().hex[:12])
    if args.estimate:
        from handlers.dump_analysis import estimate_analysis

        if args.preflight or args.selection or analysis_filters(args) or args.output_dir:
            parser.error(
                "--estimate samples the whole dataset without filters, selection, preflight or output directory"
            )
        estimate = estimate_analysis(
            project,
            resolve_dataset(args.dataset),
            args.rule,
            args.rules_dir,
            args.mapping,
            args.report_level,
            columns=columns,
        )
        emit_result(estimate, "Analysis estimate", json_output=args.json)
        return None
    report = analyze_dump(
        project,
        resolve_dataset(args.dataset),
        output,
        rule=args.rule,
        rules_dir=args.rules_dir,
        selection=resolve_selection(args.selection) if args.selection else None,
        filters=analysis_filters(args),
        mapping_path=args.mapping,
        preflight_only=args.preflight,
        report_level=args.report_level,
        columns=columns,
        progress=_progress,
    )
    result = {
        "status": report["status"],
        "report": str(output.resolve() / "report.json"),
        "html": str(output.resolve() / "report.html"),
        "rules": len(report["rules"]),
        "report_level": args.report_level,
        "reason": report.get("reason"),
    }

    return result, report


def _human_result(args, result, report):
    human_result = result

    if args.action == "summary":
        human_result = {
            key: result[key]
            for key in ("status", "dataset_id", "created_at", "counts", "quality")
            if key in result
        }
        human_result["files"] = [
            {
                **{
                    key: item[key]
                    for key in (
                        "name",
                        "status",
                        "format",
                        "size",
                        "read",
                        "accepted",
                        "rejected",
                        "sha256",
                        "error",
                    )
                    if key in item
                },
                "profile": (
                    item.get("profile", {}).get("id")
                    if isinstance(item.get("profile"), dict)
                    else item.get("profile")
                ),
            }
            for item in result.get("files", [])
        ]
        human_result["details"] = (
            "Use dump show --row N for event values; dump summary --json for the complete manifest."
        )
    elif args.action == "analyze":
        human_result = {
            **result,
            "rules": [
                {
                    key: item[key]
                    for key in ("path", "status", "counts", "reason", "readiness")
                    if key in item
                }
                for item in report["rules"]
            ],
            "limitations": report.get("limitations", []),
        }

    return human_result


def execute(project, parser, args, columns):
    if args.action in {"import", "recover"} and not 1 <= args.timeout <= 86400:
        parser.error("timeout must be between 1 and 86400")

    report = {}
    reader_options = (
        {
            key: getattr(args, key)
            for key in ("encoding", "delimiter", "null_value", "max_expanded_mib")
        }
        if args.action in {"import", "preview"}
        else {}
    )

    if args.action == "explain":
        return _explain_decision(args)

    if args.action == "recover":
        result = _recover_dataset(project, parser, args)

    elif args.action == "preview":
        result = preview_source(
            args.source,
            profile=args.profile,
            limit=args.limit,
            reader_options=reader_options,
        )
    elif args.action == "select":
        if args.name and args.output_dir:
            parser.error("--name and --output-dir are mutually exclusive")

        name = args.name or "selection-" + uuid4().hex[:12]

        if not re.fullmatch("[A-Za-z0-9_-]{1,80}", name):
            parser.error("Invalid selection name")

        output = args.output_dir or data_root() / "selections" / name
        result = create_selection(
            resolve_dataset(args.dataset), output, analysis_filters(args), columns
        )
        result["selection_directory"] = str(output.resolve())
    elif args.action == "selections":
        items = []

        for path in sorted((data_root() / "selections").glob("*/selection.json")):
            item = DECODER.decode(path.read_text(encoding="utf-8"))
            items.append(
                {
                    "name": path.parent.name,
                    "path": str(path.parent),
                    "count": item["count"],
                    "dataset_id": item["dataset_id"],
                    "status": item["status"],
                },
            )

        result = {"status": "passed", "selections": items}
    elif args.action == "analyze":
        analysis = _analyze_dataset(project, parser, args, columns)
        if analysis is None:
            return 0
        result, report = analysis

    elif args.action == "import":
        result = _import_dataset(project, parser, args, columns, reader_options)

    elif args.action == "profiles":
        result = {"status": "passed", "profiles": PROFILES}
    elif args.action == "list":
        items = []

        for path in sorted((data_root() / "evidence").glob("*/manifest.json")):
            try:
                manifest = json.loads(path.read_text(encoding="utf-8"))
                items.append(
                    {
                        "name": path.parent.name,
                        "path": str(path.parent),
                        "status": manifest["status"],
                        "created_at": manifest["created_at"],
                        "counts": manifest["counts"],
                    },
                )
            except (OSError, ValueError, KeyError) as exc:
                items.append(
                    {"path": str(path.parent), "status": "error", "reason": str(exc)}
                )

        result = {"status": "passed", "datasets": items}
    else:
        dataset = resolve_dataset(args.dataset)

        if args.action == "summary":
            result = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
        elif args.action == "issues":
            result = list_issues(dataset, after=args.after, limit=args.limit)
        elif args.action == "verify":
            result = verification_result(dataset)
        elif args.action == "show":
            if args.row <= 0:
                parser.error("row must be positive")

            result = inspect_dataset(dataset, row_id=args.row)

            if not result["items"]:
                result.update(status="error", reason="No such row in dataset")
        else:
            result = inspect_dataset(
                dataset,
                host=args.host,
                event_type=args.event_type,
                text=args.text,
                start=args.start,
                end=args.end,
                limit=args.limit,
                after=args.after,
            )

    if columns is not None:
        result = {
            **result,
            "columns": columns.summary(),
            "resources": columns.workload.summary(),
        }
        if columns.workload.stop:
            result["coverage"] = "incomplete"
    human_result = _human_result(args, result, report)

    emit_result(
        result,
        "Evidence / " + args.action,
        json_output=args.json,
        human_payload=human_result,
    )

    return {
        "passed": 0,
        "passed_with_warnings": 0,
        "partial": 3,
        "needs_verification": 3,
        "interrupted": 130,
    }.get(
        result["status"],
        2,
    )
