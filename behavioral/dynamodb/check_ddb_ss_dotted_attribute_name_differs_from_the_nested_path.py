"""ddb-ss-dotted-attribute-name-differs-from-the-nested-path."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ss-dotted-attribute-name-differs-from-the-nested-path"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: Five seeded records: (id, timestamp, status, category, score, name, email). The assertions
#: derive every expected set from these at run time.
_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)

#: The literal top-level attribute name, dot included, and the map path that spells the same text.
_DOTTED = "contact.email"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A placeholder bound to `contact.email` names the top-level attribute with a dot; `#c.#e` names the email key inside a `contact` map.

    attribute_exists, attribute_type and ProjectionExpression must each resolve the two to different items.
    """
    ddb = ctx.client("dynamodb")
    flat = {r[0]: {_DOTTED: {"S": r[6]}} for r in _ROWS if r[2] == "active"}
    nested = {r[0]: {"contact": {"M": {"email": {"S": r[6]}}}} for r in _ROWS if r[2] == "inactive"}
    name = _seed(ctx, "dot", {**flat, **nested})
    want_flat, want_nested = sorted(flat), sorted(nested)
    assert (len(want_flat), len(want_nested)) == (2, 1), f"seed-derived expectations moved: {want_flat!r} {want_nested!r}"
    names = {"#d": _DOTTED, "#c": "contact", "#e": "email"}

    def ids(expr, used, vals=None):
        kw = {"ExpressionAttributeValues": vals} if vals else {}
        return _ids(_scan_all(ddb, TableName=name, FilterExpression=expr,
                              ExpressionAttributeNames={k: names[k] for k in used}, **kw))

    cases = (
        ("attribute_exists(#d)", ("#d",), None, want_flat),
        ("attribute_exists(#c.#e)", ("#c", "#e"), None, want_nested),
        ("attribute_type(#d, :t)", ("#d",), {":t": {"S": "S"}}, want_flat),
        ("attribute_type(#c, :t)", ("#c",), {":t": {"S": "M"}}, want_nested),
    )
    for expr, used, vals, want in cases:
        got = ids(expr, used, vals)
        assert got == want, f"{expr} with {_DOTTED!r} rows {want_flat!r} returned {got!r}, expected {want!r}"

    def key(rid):
        return {"id": {"S": rid}, "timestamp": {"N": next(r[1] for r in _ROWS if r[0] == rid)}}

    top = ddb.get_item(TableName=name, Key=key(want_flat[0]), ConsistentRead=True,
                       ProjectionExpression="#d", ExpressionAttributeNames={"#d": _DOTTED})["Item"]
    assert top == flat[want_flat[0]], f"projecting {_DOTTED!r} returned {top!r}, expected {flat[want_flat[0]]!r}"
    path = ddb.get_item(TableName=name, Key=key(want_nested[0]), ConsistentRead=True,
                        ProjectionExpression="#c.#e",
                        ExpressionAttributeNames={"#c": "contact", "#e": "email"})["Item"]
    assert path == nested[want_nested[0]], (
        f"projecting the map path contact.email returned {path!r}, expected {nested[want_nested[0]]!r}"
    )


def _item(row) -> dict:
    """One seed row as a typed DynamoDB item: score and the sort key are numbers, the rest strings."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


def _seed(ctx, short: str, extra=None) -> str:
    """A fresh tagged table keyed id + timestamp, seeded in one BatchWriteItem; ``extra`` adds attributes by id."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbss-{short}-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "N"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    items = [{**_item(r), **(extra or {}).get(r[0], {})} for r in _ROWS]
    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": i}} for i in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"seeding BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed"
    )
    return name


def _ids(items) -> list:
    """The sorted id of every returned item."""
    return sorted(i["id"]["S"] for i in items)


def _scan_all(ddb, **kw) -> list:
    """Every item of a strongly consistent scan, across pages."""
    items, start = [], None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(ConsistentRead=True, **kw, **extra)
        items.extend(page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            return items


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
