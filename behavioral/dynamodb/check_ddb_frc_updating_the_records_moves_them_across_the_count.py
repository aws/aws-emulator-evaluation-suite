"""ddb-frc-updating-the-records-moves-them-across-the-count."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-updating-the-records-moves-them-across-the-count"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """SET on item3 raises the filtered count to 3; REMOVE tag on item1 drops it back to 2.

    The count is live: SET tag = '' joins the predicate; a removed tag is not equal to ''.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "upd")
    _seed(ctx, name)
    def count():
        return _scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES,
                     Select="COUNT")["count"]
    before = count()
    assert before == 2, f"the seeded count is {before!r}, expected 2"
    got = ddb.update_item(TableName=name, Key={"id": {"S": "item3"}},
                          UpdateExpression="SET tag = :e, ResolvedAt = :t",
                          ExpressionAttributeValues={":e": {"S": ""}, ":t": {"N": "1700000000"}},
                          ReturnValues="ALL_NEW")["Attributes"]
    assert got == {"id": {"S": "item3"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1700000000"}}, (
        f"UpdateItem ALL_NEW returned {got!r}"
    )
    mid = count()
    assert mid == 3, f"after setting item3's tag to '' and ResolvedAt positive the count is {mid!r}, expected 3"
    ddb.update_item(TableName=name, Key={"id": {"S": "item1"}}, UpdateExpression="REMOVE tag")
    after = count()
    assert after == 2, f"after removing item1's tag the count is {after!r}, expected 2"
    ids = _ids(_scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES)["items"])
    assert ids == ("item2", "item3"), f"the matching ids are {ids!r}, expected ('item2', 'item3')"


# Three items under an `id` (S) hash key: two with an EMPTY `tag` and a positive `ResolvedAt`,
# one tagged `active` with `ResolvedAt` 0. Every expected count is derived from these.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The filter predicate under test.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed: the ids the predicate selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """An on-demand table keyed by id (S) HASH."""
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
    """Write the seed items in one BatchWriteItem."""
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
