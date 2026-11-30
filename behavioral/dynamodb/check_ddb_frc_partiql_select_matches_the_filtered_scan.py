"""ddb-frc-partiql-select-matches-the-filtered-scan."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-frc-partiql-select-matches-the-filtered-scan"
GROUP = "data-plane"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteStatement, with the predicate given inline and as bound parameters, returns the same
    item ids as the equivalent Scan's FilterExpression -- including an empty string literal, which
    PartiQL must parse as an empty string, not NULL.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx, "pq")
    _seed(ctx, name)
    def run_stmt(stmt, params=None):
        ids, token = [], None
        while True:
            kw = {"Statement": stmt, "ConsistentRead": True}
            if params:
                kw["Parameters"] = params
            if token:
                kw["NextToken"] = token
            page = ddb.execute_statement(**kw)
            ids.extend(i["id"]["S"] for i in page["Items"])
            token = page.get("NextToken")
            if not token:
                return tuple(sorted(ids))
    literal = run_stmt(f'SELECT id FROM "{name}" WHERE tag = \'\' AND ResolvedAt > 0')
    param = run_stmt(f'SELECT id FROM "{name}" WHERE tag = ? AND ResolvedAt > ?', [{"S": ""}, {"N": "0"}])
    scan = _ids(_scan(ddb, name, FilterExpression=_FILTER, ExpressionAttributeValues=_VALUES)["items"])
    assert literal == _MATCH, f"PartiQL with literals returned {literal!r}, expected {_MATCH!r}"
    assert param == _MATCH, f"PartiQL with parameters returned {param!r}, expected {_MATCH!r}"
    assert scan == literal, f"Scan returned {scan!r} where PartiQL returned {literal!r}"


# Three items under an `id` (S) hash key: two carry an EMPTY `tag` string and a positive
# `ResolvedAt`, one is tagged `active` with `ResolvedAt` 0. Every count below is derived from these.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)

#: The predicate under test: an empty-string equality ANDed with a numeric inequality.
_FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
_VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}

#: Derived from the seed, never typed: the ids the predicate selects, and the rest.
_MATCH = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS
                      if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0))
_REST = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS if i["id"]["S"] not in _MATCH))
_ALL = tuple(sorted(i["id"]["S"] for i in _SEED_ITEMS))


def _make_table(ctx, label: str, gsi_on_tag: bool = False) -> str:
    """An on-demand table keyed by id (S) HASH, under a minted name."""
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
    """Writes all seed items in one BatchWriteItem."""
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
