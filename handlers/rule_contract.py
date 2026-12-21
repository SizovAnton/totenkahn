from pathlib import Path
from typing import Any

CONTRACT_ID = "totenkahn-rule-v1"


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
            "selections": "Nonempty field dictionaries; all fields required",
            "conditions": "Named selections, lowercase and/or/not, parentheses; precedence not > and > or",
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
            "Condition lists, 1/all of selections, wildcard selection references",
            "Keyword selections and lists of selection dictionaries",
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
        },
    }


def inspect_rule(path):
    from handlers.file_handlers import load_sigma_rule
    from handlers.matching import validate_rule
    from rule_condition.prepare import prepare_condition
    from rule_condition.collect_references import collect_references
    from rule_condition.condition_operand_parsers import parse_condition

    result: dict[str, Any] = {
        "contract": CONTRACT_ID,
        "path": str(Path(path)),
        "scope": "Rule compatibility only; no events evaluated",
    }
    try:
        rule, snapshot = load_sigma_rule(path, with_snapshot=True)
        result["sha256"] = snapshot["sha256"]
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
