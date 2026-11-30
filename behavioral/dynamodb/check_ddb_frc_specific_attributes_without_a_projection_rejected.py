"""ddb-frc-specific-attributes-without-a-projection-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-specific-attributes-without-a-projection-rejected"
GROUP = "filter-expression-validation"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Scan with Select=SPECIFIC_ATTRIBUTES and a FilterExpression but no ProjectionExpression is
    refused with the exact ValidationException message; the identical call WITH a projection
    succeeds, filters first, and returns only the projected attribute."""
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "spec")
    _seed(ctx, name)
    good = _scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES,
                 Select="SPECIFIC_ATTRIBUTES", ProjectionExpression="id")
    assert _ids(good["items"]) == _MATCH, f"the control scan returned {_ids(good['items'])!r}, expected {_MATCH!r}"
    shapes = sorted(sorted(i) for i in good["items"])
    assert shapes == [["id"]] * len(_MATCH), f"the projected control returned attributes {shapes!r}"
    code, message = _error_code(lambda: ddb.scan(TableName=name, FilterExpression=_FILTER,
                                                  ExpressionAttributeValues=_VALUES,
                                                  Select="SPECIFIC_ATTRIBUTES"))
    assert code == "ValidationException", (
        f"SPECIFIC_ATTRIBUTES without a projection was refused {code!r}, expected ValidationException"
    )
    assert message == (
        "1 validation error detected: Must specify the AttributesToGet or ProjectionExpression "
        "when choosing to get SPECIFIC_ATTRIBUTES"
    ), f"expected AWS's exact ValidationException message, got {message!r}"


# Three items under an `id` (S) hash key: two with an EMPTY `tag` string and a positive
# `ResolvedAt`, one tagged `active` with `ResolvedAt` 0. Every count below is derived from these
# bytes, never typed separately.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The filter predicate under test.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed, never typed: the ids the filter above selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """A table shaped id (S) HASH, on demand, under a minted name."""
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
    """One BatchWriteItem seeding all three items."""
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


def _error_code(fn) -> tuple:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
