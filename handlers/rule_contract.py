from pathlib import Path
from typing import Any

CONTRACT_ID = "totenkahn-rule-v1.1"


class RuleValidationError(ValueError):
    def __init__(self, message, category="invalid_rule", location="rule"):
        super().__init__(message)
        self.category = category
        self.location = location


def unsupported(message, location):
    raise RuleValidationError(message, "unsupported_rule", location)


def compatibility_matrix():
    return {
        "contract": CONTRACT_ID,
        "scope": "Single-event local Sigma subset; not backend equivalence or correlation",
        "supported": {
            "selections": "AND within each field map; OR across a list of maps",
            "conditions": "Named selections, 1/all of them or * patterns, not > and > or, parentheses, condition lists (OR)",
            "text": "Equality, contains, startswith, endswith; Sigma * and ? wildcards with backslash escaping; case-insensitive unless cased",
            "lists": "Expected list OR; final all modifier requires every expected value; each may match a different actual element",
            "presence": "exists with boolean; present null counts as present",
            "null": "Bare YAML null compares the complete present field; missing is unknown",
            "numbers": "gt, gte, lt, lte: finite decimal numbers; no booleans, units or implicit hex",
            "networks": "cidr: strict IPv4/IPv6 network and address membership",
            "modifiers": "One comparison modifier; optional cased for text; optional final all for expected lists",
        },
        "unsupported": [
            "Correlation, timeframe, aggregation, temporal joins",
            "Unbound keyword selections",
            "Regular expressions, fieldref, encoding and other unlisted modifiers",
            "Expected boolean values outside exists; nested values and null inside expected lists",
            "YAML merge keys, duplicate mapping keys and multiple YAML documents",
        ],
        "unknown_policy": "Any missing/unsupported referenced field prevents a confirmed event decision, even under NOT or an otherwise decisive Boolean branch. Use exists for explicit absence checks.",
        "decisions": ["match", "no_match", "insufficient_data", "not_applicable"],
        "rule_errors": ["invalid_rule", "unsupported_rule"],
        "limits": {
            "condition_characters": 4096,
            "condition_tokens": 256,
            "parenthesis_depth": 32,
            "expanded_group_references": 1024,
        },
    }


def inspect_rule(path):
    from handlers.rule_schema import assess, PROFILE
    from hashlib import sha256
    from handlers.file_handlers import read_rule_bytes, parse_rule_bytes
    from handlers.matching import validate_rule, selection_items
    from rule_condition.prepare import prepare_condition
    from rule_condition.collect_references import collect_references
    from rule_condition.condition_operand_parsers import parse_condition

    result: dict[str, Any] = {
        "contract": CONTRACT_ID,
        "path": str(Path(path)),
        "scope": "Local compatibility and separate schema checks. No events evaluated.",
        "schema": {"profile": PROFILE, "status": "not_evaluated"},
    }
    try:
        raw = read_rule_bytes(path)
        result["sha256"] = sha256(raw).hexdigest()
        rule = parse_rule_bytes(raw)
        if not isinstance(rule, dict):
            raise RuleValidationError("Expected a single rule object")
        result["schema"] = assess(rule)
        validate_rule(rule)
        references = sorted(
            collect_references(
                prepare_condition(
                    rule["detection"], parse_condition, collect_references
                )
            )
        )
        result.update(
            status="passed",
            referenced_blocks=references,
            referenced_fields=sorted({
                key.split("|", 1)[0] for name in references
                for key, _ in selection_items(rule["detection"][name], name)
            }),
            unused_blocks=sorted(
                set(rule["detection"]) - {"condition"} - set(references)
            ),
            logsource=rule["logsource"],
            condition=rule["detection"]["condition"],
        )
    except RuleValidationError as exc:
        result.update(
            status="error",
            category=exc.category,
            location=exc.location,
            reason=str(exc),
        )
    return result
