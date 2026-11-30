"""ddb-frc-reseeding-after-an-update-reverts-the-record-and-drops-the-added-attribute."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-reseeding-after-an-update-reverts-the-record-and-drops-the-added-attribute"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Re-running the BatchWriteItem seed after an UpdateItem reverts that record whole: the attribute the update added is gone and the count returns to 2.

    A PutRequest replaces the stored item rather than merging into it, so a re-seed resets drifted records.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "revert")
    _seed(ctx, name)
    record = _SEED_ITEMS[2]
    key = {"id": record["id"]}

    ddb.update_item(TableName=name, Key=key, UpdateExpression="SET tag = :e, ResolvedAt = :t, #n = :n",
                    ExpressionAttributeNames={"#n": "note"},
                    ExpressionAttributeValues={":e": {"S": ""}, ":t": {"N": "7"}, ":n": {"S": "reopened"}})
    drifted = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    want_drift = {**record, "tag": {"S": ""}, "ResolvedAt": {"N": "7"}, "note": {"S": "reopened"}}
    assert drifted == want_drift, f"the update left {drifted!r}, expected {want_drift!r}"
    joined = _scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES, Select="COUNT")
    assert joined["count"] == len(_MATCH) + 1, (
        f"with the updated record the filter counts {joined['count']!r}, expected {len(_MATCH) + 1}"
    )

    _seed(ctx, name)
    reverted = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    assert reverted == record, (
        f"after re-seeding the record reads {reverted!r}, expected exactly the seed {record!r}; a "
        f"merge would keep 'note'"
    )
    res = _scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES)
    assert (_ids(res["items"]), res["scanned"]) == (_MATCH, len(_SEED_ITEMS)), (
        f"after re-seeding the filter returns {_ids(res['items'])!r} of {res['scanned']!r} examined, "
        f"expected {_MATCH!r} of {len(_SEED_ITEMS)}"
    )
    stored = sorted(_scan(ddb, name)["items"], key=lambda i: i["id"]["S"])
    assert stored == sorted(_SEED_ITEMS, key=lambda i: i["id"]["S"]), (
        f"after re-seeding the table holds {stored!r}, expected the seed items unchanged"
    )


# Seed: two items with an EMPTY `tag` string and a positive `ResolvedAt`, one tagged `active`
# with `ResolvedAt` 0. Every expected count is derived from these items.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The filter under test: empty tag and a positive ResolvedAt.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed: the ids the filter selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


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


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
