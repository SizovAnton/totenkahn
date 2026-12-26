"""Offline checks for the SigmaHQ detection-rule JSON Schema V2.0.0.

This is a fixed profile, not a general JSON Schema interpreter. UUID format
assertions are enabled. Calendar validity and authoring advice are separate.
"""
from datetime import date
import re
from uuid import UUID

PROFILE = "sigma-detection-rule-schema-v2.0.0+uuid"
SOURCE = "https://github.com/SigmaHQ/sigma-specification/blob/main/json-schema/sigma-detection-rule-schema.json"
DATE = re.compile(r"\d{4}-(0[1-9]|1[012])-(0[1-9]|[12][0-9]|3[01])$")
TAG = re.compile(r"[a-z0-9_-]+\.[a-z0-9._-]+$")
CHOICES = {
    "level": ("informational", "low", "medium", "high", "critical"),
    "status": ("stable", "test", "experimental", "deprecated", "unsupported"),
    "related_type": ("derived", "obsolete", "merged", "renamed", "similar"),
}


def valid_id(value):
    if not isinstance(value, str) or len(value) != 36:
        return False
    try:
        return str(UUID(value)) == value.lower()
    except ValueError:
        return False


def assess(rule):
    errors, warnings = [], []

    def error(path, reason):
        errors.append({"path": path, "reason": reason})

    def warn(path, reason):
        warnings.append({"path": path, "reason": reason})

    def string(path, value, limit=None):
        if not isinstance(value, str):
            error(path, "Expected a string")
        elif limit and len(value) > limit:
            error(path, f"Maximum length is {limit}")

    for key in ("title", "logsource", "detection"):
        if key not in rule:
            error(key, "Required property missing")
    for key in ("title", "name", "taxonomy", "description", "license", "author"):
        if key in rule:
            limit = {"title": 256, "name": 256, "taxonomy": 256, "description": 65535}
            string(key, rule[key], limit.get(key))
            if isinstance(rule[key], str) and not rule[key].strip():
                warn(key, "Blank metadata")
    for key in ("status", "level"):
        if key in rule and rule[key] not in CHOICES[key]:
            error(key, "Expected one of " + ", ".join(CHOICES[key]))
    if "id" not in rule:
        warn("id", "No stable rule identifier")
    elif not valid_id(rule["id"]):
        error("id", "Expected a hyphenated UUID")
    related = rule.get("related", [])
    if not isinstance(related, list):
        error("related", "Expected an array")
    else:
        for index, item in enumerate(related):
            path = f"related[{index}]"
            if not isinstance(item, dict):
                error(path, "Expected an object")
                continue
            if not valid_id(item.get("id")):
                error(path + ".id", "Expected a hyphenated UUID")
            elif valid_id(rule.get("id")) and item["id"].lower() == rule["id"].lower():
                warn(path + ".id", "Rule refers to itself")
            if item.get("type") not in CHOICES["related_type"]:
                error(path + ".type", "Missing or unknown relationship type")
    dates = {}
    for key in ("date", "modified"):
        if key not in rule:
            continue
        value = rule[key]
        if type(value) is date:
            value = value.isoformat()
        if not isinstance(value, str) or not DATE.match(value):
            error(key, "Expected YYYY-MM-DD")
            continue
        try:
            dates[key] = date.fromisoformat(value)
        except ValueError:
            warn(key, "Not a calendar date")
    if len(dates) == 2 and dates["modified"] < dates["date"]:
        warn("modified", "Modification predates creation")
    for key in ("tags", "fields", "scope", "references", "falsepositives"):
        items = rule.get(key, [])
        if not isinstance(items, list):
            error(key, "Expected an array")
            continue
        seen = set()
        for index, item in enumerate(items):
            path = f"{key}[{index}]"
            if not isinstance(item, str):
                error(path, "Expected a string")
                continue
            if key != "scope" and item in seen:
                error(path, "Duplicate entry")
            seen.add(item)
            if key == "tags" and not TAG.match(item):
                error(path, "Expected a lowercase namespaced tag")
            if key in ("scope", "falsepositives") and len(item) < 2:
                error(path, "Minimum length is 2")
    source = rule.get("logsource", {})
    if not isinstance(source, dict):
        error("logsource", "Expected an object")
    else:
        for key in ("product", "service", "category", "definition"):
            if key in source:
                string("logsource." + key, source[key])
    detection = rule.get("detection", {})
    if not isinstance(detection, dict):
        error("detection", "Expected an object")
    elif "detection" in rule:
        if "condition" not in detection:
            error("detection.condition", "Required property missing")
        for key, block in detection.items():
            path = "detection." + key
            if key == "condition":
                string(path, block)
            elif isinstance(block, list):
                for index, item in enumerate(block):
                    if not (type(item) in (str, int, dict) or
                            type(item) is float and item.is_integer()):
                        error(f"{path}[{index}]", "Expected string, integer or object")
            elif not isinstance(block, dict):
                error(path, "Expected a map or list")
    return {
        "profile": PROFILE, "status": "failed" if errors else "passed",
        "error_count": len(errors), "errors": errors[:50],
        "warning_count": len(warnings), "warnings": warnings[:50],
        "id": rule["id"].lower() if valid_id(rule.get("id")) else None,
        "name": rule.get("name") if isinstance(rule.get("name"), str) else None,
    }
