"""describe-table-reports-each-gsi-and-its-query-returns-that-projection."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-table-reports-each-gsi-and-its-query-returns-that-projection"
GROUP = "secondary-index-description"
SERVICES = ["dynamodb"]

_SPECS = {
    "by-shelf": {
        "KeySchema": [{"AttributeName": "shelf", "KeyType": "HASH"}],
        "Projection": {"ProjectionType": "KEYS_ONLY"},
    },
    "by-shelf-cost": {
        "KeySchema": [
            {"AttributeName": "shelf", "KeyType": "HASH"},
            {"AttributeName": "cost", "KeyType": "RANGE"},
        ],
        "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["label"]},
    },
}
_STOCK = [
    {"sku": {"S": "s-1"}, "shelf": {"S": "north"}, "cost": {"N": "30"}, "label": {"S": "lamp"},
     "memo": {"S": "fragile"}},
    {"sku": {"S": "s-2"}, "shelf": {"S": "north"}, "cost": {"N": "10"}, "label": {"S": "mug"},
     "memo": {"S": "boxed"}},
    {"sku": {"S": "s-3"}, "shelf": {"S": "south"}, "cost": {"N": "5"}, "memo": {"S": "loose"}},
]


def _await_active(ddb, name: str, budget_s: float = 300.0) -> dict:
    """Poll DescribeTable until the table and every global secondary index are ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            table = ddb.describe_table(TableName=name)["Table"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            table = {"TableStatus": "NOT_VISIBLE"}
        if table["TableStatus"] == "ACTIVE" and all(
            ix["IndexStatus"] == "ACTIVE" for ix in table.get("GlobalSecondaryIndexes", [])
        ):
            return table
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} and its indexes were not ACTIVE within {budget_s}s")
        time.sleep(1.0)


def _drop_table(ddb, name: str, budget_s: float = 300.0) -> None:
    """Delete the table once it leaves CREATING or UPDATING, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in ("ACTIVE", "DELETING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} stayed {status} for {budget_s}s; not deleted")
        time.sleep(1.0)
    if status == "ACTIVE":
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _query_until(ddb, name: str, index: str, shelf: str, count: int, budget_s: float = 60.0) -> list:
    """Query ``index`` for ``shelf`` until it holds ``count`` items; index reads lag the table."""
    deadline = time.monotonic() + budget_s
    while True:
        items = ddb.query(
            TableName=name, IndexName=index, KeyConditionExpression="shelf = :s",
            ExpressionAttributeValues={":s": {"S": shelf}},
        )["Items"]
        if len(items) == count:
            return items
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{index!r} held {len(items)} item(s) for {shelf!r}, never {count}, in {budget_s}s"
            )
        time.sleep(1.0)


@tags(
    "axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
    "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """DescribeTable reports every global secondary index with its key schema, projection and ARN,
    and a Query on each index returns exactly the attributes that description says it projects.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-gsidesc-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "shelf", "AttributeType": "S"},
            {"AttributeName": "cost", "AttributeType": "N"},
        ],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{"IndexName": n, **spec} for n, spec in _SPECS.items()],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    table = _await_active(ddb, name)

    described = {ix["IndexName"]: ix for ix in table["GlobalSecondaryIndexes"]}
    assert set(described) == set(_SPECS), f"DescribeTable listed indexes {sorted(described)!r}"
    for index, spec in _SPECS.items():
        got = described[index]
        assert got["KeySchema"] == spec["KeySchema"], f"{index!r} KeySchema was {got['KeySchema']!r}"
        assert got["Projection"] == spec["Projection"], f"{index!r} Projection was {got['Projection']!r}"
        assert got["IndexArn"] == f"{table['TableArn']}/index/{index}", (
            f"{index!r} IndexArn {got['IndexArn']!r} is not under the table's ARN"
        )
        assert "Backfilling" not in got, f"{index!r} made with the table reported Backfilling {got!r}"
    assert "LocalSecondaryIndexes" not in table, (
        f"a table with no local index described {table['LocalSecondaryIndexes']!r}"
    )

    for row in _STOCK:
        ddb.put_item(TableName=name, Item=row)

    keys_only = _query_until(ddb, name, "by-shelf", "north", 2)
    shapes = sorted(sorted(i) for i in keys_only)
    assert shapes == [["shelf", "sku"], ["shelf", "sku"]], (
        f"the KEYS_ONLY index returned attribute sets {shapes!r}"
    )

    included = _query_until(ddb, name, "by-shelf-cost", "north", 2)
    assert [i["cost"]["N"] for i in included] == ["10", "30"], (
        f"the INCLUDE index did not return its sort key in ascending order: {included!r}"
    )
    want = [{k: row[k] for k in ("sku", "shelf", "cost", "label")} for row in (_STOCK[1], _STOCK[0])]
    assert included == want, f"the INCLUDE index returned {included!r}, expected {want!r}"

    unlabelled = _query_until(ddb, name, "by-shelf-cost", "south", 1)
    assert unlabelled == [{k: _STOCK[2][k] for k in ("sku", "shelf", "cost")}], (
        f"an item without the included attribute came back as {unlabelled!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
