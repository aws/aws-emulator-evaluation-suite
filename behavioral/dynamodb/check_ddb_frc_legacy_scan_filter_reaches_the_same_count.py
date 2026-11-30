"""ddb-frc-legacy-scan-filter-reaches-the-same-count."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-legacy-scan-filter-reaches-the-same-count"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ScanFilter {tag EQ '', ResolvedAt GT 0} with ConditionalOperator AND counts the same 2 of 3.

    The legacy ScanFilter parameter is a separate request path through the service: an emulator
    that implements only FilterExpression either rejects it or ignores it (Count 3).
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "leg")
    _seed(ctx, name)
    unfiltered = _scan(ddb, name, Select="COUNT")
    assert unfiltered["count"] == len(_SEED_ITEMS) == 3, (
        f"the unfiltered positive control counted {unfiltered['count']!r}, expected "
        f"{len(_SEED_ITEMS)} — the filtered Count below is only meaningful against this baseline"
    )
    res = _scan(ddb, name, Select="COUNT", ConditionalOperator="AND", ScanFilter={
        "tag": {"AttributeValueList": [{"S": ""}], "ComparisonOperator": "EQ"},
        "ResolvedAt": {"AttributeValueList": [{"N": "0"}], "ComparisonOperator": "GT"}})
    assert (res["count"], res["scanned"]) == (len(_MATCH), len(_SEED_ITEMS)), (
        f"the ScanFilter route reports Count {res['count']!r} / ScannedCount {res['scanned']!r}, "
        f"expected {len(_MATCH)} / {len(_SEED_ITEMS)}"
    )
    items = _scan(ddb, name, ConditionalOperator="AND", ScanFilter={
        "tag": {"AttributeValueList": [{"S": ""}], "ComparisonOperator": "EQ"},
        "ResolvedAt": {"AttributeValueList": [{"N": "0"}], "ComparisonOperator": "GT"}})
    assert _ids(items["items"]) == _MATCH, f"the ScanFilter route returned {_ids(items['items'])!r}"


# ===== inlined estate: seed =====
# What the carved-away `AwsCustomResource PopulateData` (one BatchWriteItem) would have written.
# Byte-identical to the stack's RequestItems: three
# items under an `id` (S) hash key, two with an EMPTY `tag` string and a positive `ResolvedAt`, one
# tagged `active` with `ResolvedAt` 0. Every count below is derived from these bytes.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The task's predicate, spelled exactly as the count query issues it.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed, never typed: the ids the task's predicate selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """The table under a minted name: id (S) HASH, on demand."""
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
    """Seeds the table with ONE BatchWriteItem."""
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
