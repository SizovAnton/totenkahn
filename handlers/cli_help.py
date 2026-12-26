import argparse
import sys
from typing import NoReturn

SCENARIOS = {
    "session": (
        'session list\n'
        '  session attach [UUID]\n'
        '  session watch [UUID]\n'
        '  session status [UUID]\n'
        '  session pause [UUID]\n'
        '  session resume [UUID]\n'
        '  session stop [UUID]\n'
        '  session detach [UUID]\n'
        '  session recover UUID\n'
        '  session report UUID --output summary.json'
    ),
    "campaign": (
        'campaign validate plan.json\n'
        '  campaign start plan.json\n'
        '  campaign rerun UUID\n'
        '  campaign list\n'
        '  campaign watch UUID\n'
        '  campaign verify UUID\n'
        '  campaign wait UUID --timeout 30m\n'
        '  campaign report UUID --output report.json'
    ),
    "fleet": (
        'fleet inventory\n'
        '  fleet certificate --certificate node.pem --warn-before 12h\n'
        '  fleet rotate alpha --current-sha256 OLD_SHA256 --certificate new.pem\n'
        '  fleet probe alpha --host controller.lab --connect-ip 192.0.2.1 --ca ca.pem --cert '
        'node.pem --key node.key --server-cert server.pem --pairing alpha.pair\n'
        '  fleet --help\n'
        '  campaign --help'
    ),
    "alert": (
        'alert verify --contract run.json --events events.json --alerts alerts.json --output-dir '
        'NEW_DIR\n'
        '  self-test alerts --output-dir NEW_DIR'
    ),
    "scenario": "scenario inspect scenario.json\n  scenario run CASE --spec scenario.json --contract collection.json",
    "rule": "rule inspect RULE.yaml\n  rule audit --rules-dir rules\n  rule support",
    "delivery": "delivery status --root DELIVERY_STORE\n  delivery test --root DELIVERY_STORE --release RELEASE_ID",
    "doctor": "doctor --mode replay",
    "self-test": (
        'self-test capacity --sizes 1000 --output-dir NEW_DIRECTORY\n'
        '  self-test operations --events 5000\n'
        '  self-test offline\n'
        '  self-test offline --stage 3 --output-dir NEW_DIRECTORY'
    ),
    "test": (
        'auto --rule RULE.yaml --technique T1033 8\n'
        '  manual --rule RULE.yaml\n'
        '  test replay --rule RULE.yaml --session SESSION_DIR'
    ),
    "dependencies": (
        'dependencies status\n'
        '  dependencies prepare\n'
        '  dependencies prepare-test --technique T1033 8\n'
        '  dependencies remove --dry-run'
    ),
    "telemetry": (
        'telemetry check --rule RULE.yaml\n'
        '  telemetry prepare --rule RULE.yaml\n'
        '  telemetry restore --dry-run'
    ),
    "dump": (
        'dump import events.evtx --name investigation\n'
        '  dump analyze investigation --rule RULE.yaml\n'
        '  dump recover DATASET --output-dir NEW_DIRECTORY'
    ),
    "case": (
        'case create --name investigation --title "Server investigation"\n'
        '  case add investigation --dataset DATASET\n'
        '  case timeline investigation\n'
        '  case assess investigation --contract collection.json'
    ),
    "hunt": (
        'hunt define CASE --name hypothesis --author ENGINEER --spec hunt.json\n'
        '  hunt run CASE --name hypothesis'
    ),
    "finding": (
        'finding list CASE\n'
        '  finding export CASE --name FINDING --baseline baseline.yaml --candidate candidate.yaml'
        ' --output-dir NEW_DIRECTORY'
    ),
    "ci": (
        'ci --config pipeline.json --output-dir NEW_DIRECTORY\n'
        '  ci --config pipeline.json --campaign UUID --output-dir NEW_DIRECTORY\n'
        '  ci revisions --repo REPOSITORY --baseline FULL_SHA --candidate FULL_SHA --output-dir '
        'NEW_DIRECTORY'
    ),
}


def examples(prog):
    if "auto" in prog.split()[1:]:
        return "auto --rule RULE.yaml --technique T1033 8 --input whoami_args=/all"

    if "manual" in prog.split()[1:]:
        return "manual --rule RULE.yaml"

    if "test replay" in prog:
        return "test replay --rule RULE.yaml --session SESSION_DIR"

    for name, text in SCENARIOS.items():
        if name in prog.split()[1:]:
            return text

    if "setup" in prog:
        return "doctor --mode replay\n  delivery --help"

    return SCENARIOS["test"]


def example_program(prog):
    return "totenkahn-setup" if "setup" in prog else "totenkahn"


class HelpfulParser(argparse.ArgumentParser):

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("formatter_class", argparse.RawDescriptionHelpFormatter)
        kwargs.setdefault("usage", "%(prog)s [options] — see scenarios below")
        super().__init__(*args, **kwargs)

        if self.epilog is None:
            self.epilog = "Examples:\n  " + example_program(self.prog) + " " + examples(self.prog)

    def error(self, message) -> NoReturn:
        hint = ""

        if "--technique" in message or "--test-number" in message:
            hint = (
                '\n'
                '--technique expects TWO values: technique ID and positive test number. Example: '
                '--technique T1033 8\n'
            )

        if "--json" in sys.argv:
            from handlers.cli_result import emit_result

            emit_result(
                {
                    "status": "error",
                    "category": "invalid_arguments",
                    "reason": message,
                    "next_action": hint.strip()
                    or f"Run {self.prog} --help for valid arguments and examples.",
                },
                "Command error",
                json_output=True,
            )
            self.exit(2)

        self.exit(
            2,
            f"\nCommand error: {message}\n{hint}\nExamples:\n  {example_program(self.prog)} {examples(self.prog)}\n\nDetails: {self.prog} --help\n",
        )


def show_overview():
    print("TOTENKAHN — choose the engineering task\n")
    print("Rule compatibility: rule inspect RULE.yaml; rule support")
    print(
        (
            'Actual alerts: alert verify --contract run.json --events events.json --alerts '
            'alerts.json\n'
            'Event sequences: scenario run CASE --spec scenario.json --contract collection.json'
        )
    )
    print("Live automatic test: auto --rule RULE.yaml --technique T1033 8")
    print("Live manual action:  manual --rule RULE.yaml")
    print("Background: manual --rule RULE.yaml --background --duration 3d")
    print(
        "Observation controls: session list/status/attach/detach/watch/pause/resume/stop/recover/report"
    )
    print("Remote evidence checks: fleet --help | campaign --help")
    print(
        "Monitor: fleet inventory --watch | fleet status --watch [--node ID] | campaign watch UUID"
    )
    print("Machine access: access show | access example --json | access validate FILE")
    print("Saved-session replay: test replay --rule RULE.yaml --session SESSION_DIR\n")
    print(
        "Live tests check readiness and ask before installing dependencies or changing audit settings."
    )
    print("Auto additionally asks before executing Atomic. Manual/replay do not install Atomic.")
    print(
        (
            'Use -y / --yes to approve scenario confirmations, including dependencies, telemetry '
            'and selected Atomic execution.'
        )
    )
    print(
        (
            'Prerequisite installation, cleanup and Sysmon EULA acceptance remain separate '
            'options. Plan/dry-run never execute changes.'
        )
    )
    print("Paths are relative to the current terminal directory; quote paths containing spaces.\n")
    print(
        "Dump analysis: dump import -> dump analyze; investigation: case -> hunt -> finding; regression: ci"
    )
    print(
        "Local five-stage acceptance: self-test offline (generated synthetic evidence; no external services)"
    )
    print(
        (
            'Operational acceptance: self-test operations --events 5000; recovery: dump recover '
            'DATASET --output-dir NEW_DIRECTORY'
        )
    )
    print("Diagnostics: dependencies, telemetry, doctor. Saved reports: reports --open")
    print("Use: totenkahn auto --help (inputs, approvals, examples).")
    print("Existing --auto / --manual / --session commands remain supported.")
