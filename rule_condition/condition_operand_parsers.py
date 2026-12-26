def parse_primary(tokens, position):
    if position >= len(tokens):
        raise ValueError("Expected a selection name or '('; reached end of condition")

    token = tokens[position]

    if isinstance(token, dict):
        return token, position + 1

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


def combine(nodes, operator):
    """Build a balanced tree to keep large groups within recursion limits."""
    while len(nodes) > 1:
        nodes = [
            {"type": operator, "left": nodes[i], "right": nodes[i + 1]}
            if i + 1 < len(nodes) else nodes[i]
            for i in range(0, len(nodes), 2)
        ]
    return nodes[0]


def expand_groups(tokens, names, budget):
    from fnmatch import fnmatchcase

    result = []
    pos = 0
    while pos < len(tokens):
        token = tokens[pos]
        if token in ("1", "all") and tokens[pos + 1:pos + 2] == ["of"]:
            if pos + 2 >= len(tokens):
                raise ValueError("Missing selection pattern after 'of'")
            pattern = tokens[pos + 2]
            if pattern in ("(", ")", "and", "or", "not") or any(c in pattern for c in "[]?"):
                raise ValueError("Invalid selection pattern")
            if pattern == "them":
                selected = [name for name in names if not name.startswith("_")]
            else:
                selected = [name for name in names if fnmatchcase(name, pattern)]
            if not selected:
                raise ValueError(f"No selections match {pattern!r}")
            budget -= len(selected)
            if budget < 0:
                raise ValueError("Condition exceeds 1024 expanded group references")
            result.append(combine(
                [{"type": "reference", "name": name} for name in selected],
                "or" if token == "1" else "and",
            ))
            pos += 3
        else:
            if "*" in token or "?" in token:
                raise ValueError("Selection patterns require '1 of' or 'all of'")
            result.append(token)
            pos += 1
    return result, budget


def parse_condition(conditions, names=()):
    expressions = conditions if isinstance(conditions, list) else [conditions]
    if not expressions or any(not isinstance(e, str) or not e.strip() for e in expressions):
        raise ValueError("Conditions must be nonempty strings")
    if sum(map(len, expressions)) > 4096:
        raise ValueError("Condition exceeds 4096 characters")
    trees = []
    token_budget, group_budget = 256, 1024
    for expression in expressions:
        depth = 0
        for char in expression:
            depth += 1 if char == "(" else -1 if char == ")" else 0
            if depth > 32:
                raise ValueError("Condition exceeds 32 nested parentheses")
        tokens = expression.replace("(", " ( ").replace(")", " ) ").split()
        token_budget -= len(tokens)
        if token_budget < 0:
            raise ValueError("Condition exceeds 256 tokens")
        tokens, group_budget = expand_groups(tokens, names, group_budget)
        node, position = parse_or(tokens, 0)
        if position != len(tokens):
            raise ValueError(f"Unexpected token: {tokens[position]!r}")
        trees.append(node)
    return combine(trees, "or")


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
