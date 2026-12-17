def parse_primary(tokens, position):
    if position >= len(tokens):
        raise ValueError("Expected a selection name or '('; reached end of condition")

    token = tokens[position]

    if token == "(":
        node, next_position = parse_or(tokens, position + 1)

        if next_position >= len(tokens) or tokens[next_position] != ")":
            raise ValueError("Expected ')' after expression")

        return (node, next_position + 1)

    if token not in ("and", "or", "not", "(", ")"):
        node = {"type": "reference", "name": token}

        return (node, position + 1)

    raise ValueError(f"Unexpected token: {token!r}")


def parse_not(tokens, position):
    if position < len(tokens) and tokens[position] == "not":
        operand, next_position = parse_not(tokens, position + 1)
        node = {"type": "not", "operand": operand}

        return (node, next_position)

    return parse_primary(tokens, position)


def parse_and(tokens, position):
    left, position = parse_not(tokens, position)

    while position < len(tokens) and tokens[position] == "and":
        right, position = parse_not(tokens, position + 1)
        left = {"type": "and", "left": left, "right": right}

    return (left, position)


def parse_or(tokens, position):
    left, position = parse_and(tokens, position)

    while position < len(tokens) and tokens[position] == "or":
        right, position = parse_and(tokens, position + 1)
        left = {"type": "or", "left": left, "right": right}

    return (left, position)


def parse_condition(conditions):
    if len(conditions) > 4096:
        raise ValueError("Condition exceeds 4096 characters")
    depth = 0
    for char in conditions:
        depth += 1 if char == "(" else -1 if char == ")" else 0
        if depth > 32:
            raise ValueError("Condition exceeds 32 nested parentheses")
    tokens = conditions.replace("(", " ( ").replace(")", " ) ").split()
    if len(tokens) > 256:
        raise ValueError("Condition exceeds 256 tokens")
    node, position = parse_or(tokens, 0)

    if position != len(tokens):
        raise ValueError(f"Unexpected token: {tokens[position]!r}")

    return node


def explain_condition(node, block_results):
    if node["type"] == "reference":
        return {
            "Type": "reference",
            "Name": node["name"],
            "Result": block_results[node["name"]],
        }

    if node["type"] == "not":
        operand = explain_condition(node["operand"], block_results)

        return {
            "Type": "not",
            "Operand": operand,
            "Result": None if operand["Result"] is None else not operand["Result"],
        }

    if node["type"] in ("and", "or"):
        left = explain_condition(node["left"], block_results)
        right = explain_condition(node["right"], block_results)

        if left["Result"] is None or right["Result"] is None:
            result = None
        elif node["type"] == "and":
            result = left["Result"] and right["Result"]
        else:
            result = left["Result"] or right["Result"]

        return {"Type": node["type"], "Left": left, "Right": right, "Result": result}

    raise ValueError(f"Unknown node type: {node['type']!r}")
