from pathlib import Path
import json
import argparse
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.file_handlers import load_sigma_rule


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rule", required=True, type=Path)
    parser.add_argument(
        "--session", type=Path, default=ROOT / "examples/regression/session",
        help="Directory containing events.json. Defaults to the synthetic example.",
    )
    args = parser.parse_args()
    events_path = args.session / "events.json"

    with events_path.open("r", encoding="utf-8") as file:
        events = json.load(file)

    load_sigma_rule(args.rule)
    print("Session:", args.session)
    print("Event count:", len(events))


if __name__ == "__main__":
    main()
