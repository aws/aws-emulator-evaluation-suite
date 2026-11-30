"""ddb-frc-size-of-the-empty-tag-is-zero."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-size-of-the-empty-tag-is-zero"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """size(tag) = 0 selects exactly the items whose tag is the empty string, matching tag = ''.

    size() is a separate evaluator path from equality: an emulator that computes it from a NULL
    placeholder, or that refuses size() on an empty value, diverges here.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "size")
    _seed(ctx, name)
    zero = _scan(ddb, name, FilterExpression="size(tag) = :z", ExpressionAttributeValues={":z": {"N": "0"}})
    eq = _scan(ddb, name, FilterExpression="tag = :e", ExpressionAttributeValues={":e": {"S": ""}})
    assert _ids(zero["items"]) == ("item1", "item2"), (
        f"size(tag) = 0 returned {_ids(zero['items'])!r}, expected ('item1', 'item2')"
    )
    assert _ids(zero["items"]) == _ids(eq["items"]), (
        f"size(tag) = 0 gave {_ids(zero['items'])!r} but tag = '' gave {_ids(eq['items'])!r}"
    )
    six = _scan(ddb, name, FilterExpression="size(tag) = :n", ExpressionAttributeValues={":n": {"N": "6"}})
    assert _ids(six["items"]) == ("item3",), (
        f"size(tag) = 6 returned {_ids(six['items'])!r}, expected ('item3',) for 'active'"
    )


# Three items under an `id` (S) hash key, two with an EMPTY `tag` string, one tagged `active`.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """Create an on-demand table with an `id` (S) hash key, optionally a GSI on tag."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name(f"sim2real-ddbfrc-{label}-")
    extra = {}
    attrs = [{"AttributeName": "id", "AttributeType": "S"}]
    if gsi_on_tag:
        attrs.append({"AttributeName": "tag", "AttributeType": "S"})
        extra["GlobalSecondaryIndexes"] = [{
            "IndexName": "by-tag", "KeySchema": [{"AttributeName": "tag", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"}}]
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=attrs,
        BillingMode="PAY_PER_REQUEST",
        **extra,
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _seed(ctx, name: str, items=_SEED_ITEMS) -> None:
    """Write the items in one BatchWriteItem."""
    resp = ctx.client("dynamodb").batch_write_item(
        RequestItems={name: [{"PutRequest": {"Item": item}} for item in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
    )


def _scan(ddb, name: str, **kwargs) -> dict:
    """Every page of a strongly consistent Scan: the items plus the summed Count and ScannedCount.

    Paginated, because Count and ScannedCount are PER PAGE; strongly consistent, because an
    eventually consistent read straight after the seeding may legitimately come back short.
    """
    out = {"items": [], "count": 0, "scanned": 0, "pages": []}
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=name, ConsistentRead=True, **kwargs, **extra)
        out["items"].extend(page.get("Items", []))
        out["count"] += page["Count"]
        out["scanned"] += page["ScannedCount"]
        out["pages"].append((page["Count"], page["ScannedCount"], "Items" in page))
        start = page.get("LastEvaluatedKey")
        if not start:
            return out


def _ids(items) -> tuple:
    return tuple(sorted(i["id"]["S"] for i in items))


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
