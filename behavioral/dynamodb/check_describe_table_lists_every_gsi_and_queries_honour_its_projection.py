"""describe-table-lists-every-gsi-and-queries-honour-its-projection."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-table-lists-every-gsi-and-queries-honour-its-projection"
GROUP = "secondary-index-description"
SERVICES = ["dynamodb"]


def _delete(ddb, name: str) -> None:
    """Remove the table and wait until DescribeTable reports it gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _settled(ddb, name: str, budget_s: float = 300.0) -> dict:
    """The table description once the table and every index it lists are ACTIVE."""
    deadline = time.monotonic() + budget_s
    desc: dict | None = None
    while True:
        try:
            desc = ddb.describe_table(TableName=name)["Table"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if desc and desc["TableStatus"] == "ACTIVE" and all(
            g["IndexStatus"] == "ACTIVE" for g in desc.get("GlobalSecondaryIndexes", [])
        ):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"table or an index was not ACTIVE after {budget_s}s: {desc!r}")
        time.sleep(2)


def _index_hits(ddb, table: str, index: str, cond: str, values: dict, names: dict,
                budget_s: float = 60.0) -> list[dict]:
    """Query ``index`` until it returns at least one item; indexes are eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        items = ddb.query(TableName=table, IndexName=index, KeyConditionExpression=cond,
                          ExpressionAttributeNames=names,
                          ExpressionAttributeValues=values)["Items"]
        if items:
            return items
        if time.monotonic() > deadline:
            raise AssertionError(f"index {index!r} returned nothing after {budget_s}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DescribeTable returns each global secondary index with its key schema, projection and ARN,
    and a Query on each index returns exactly the attributes that projection describes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-gsidesc-")
    by_owner, by_city = "owner-keys", "city-include"

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "asset", "AttributeType": "S"},
            {"AttributeName": "owner", "AttributeType": "S"},
            {"AttributeName": "city", "AttributeType": "S"},
            {"AttributeName": "since", "AttributeType": "N"},
        ],
        KeySchema=[{"AttributeName": "asset", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[
            {
                "IndexName": by_owner,
                "KeySchema": [{"AttributeName": "owner", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            },
            {
                "IndexName": by_city,
                "KeySchema": [
                    {"AttributeName": "city", "KeyType": "HASH"},
                    {"AttributeName": "since", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["label"]},
            },
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _delete(ddb, name))
    desc = _settled(ddb, table)

    assert "GlobalSecondaryIndexes" in desc, f"DescribeTable listed no global indexes: {desc!r}"
    gsis = {g["IndexName"]: g for g in desc["GlobalSecondaryIndexes"]}
    assert sorted(gsis) == sorted([by_owner, by_city]), (
        f"DescribeTable listed global indexes {sorted(gsis)!r}, expected both created indexes"
    )
    owner_d, city_d = gsis[by_owner], gsis[by_city]
    assert owner_d["KeySchema"] == [{"AttributeName": "owner", "KeyType": "HASH"}], (
        f"{by_owner} key schema reads {owner_d['KeySchema']!r}"
    )
    assert city_d["KeySchema"] == [
        {"AttributeName": "city", "KeyType": "HASH"},
        {"AttributeName": "since", "KeyType": "RANGE"},
    ], f"{by_city} key schema reads {city_d['KeySchema']!r}"
    assert owner_d["Projection"] == {"ProjectionType": "KEYS_ONLY"}, (
        f"{by_owner} projection reads {owner_d['Projection']!r}"
    )
    assert city_d["Projection"] == {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["label"]}, (
        f"{by_city} projection reads {city_d['Projection']!r}"
    )
    table_arn = desc.get("TableArn", "")
    arn_shape = (
        rf"arn:aws[a-z-]*:dynamodb:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":table/{re.escape(table)}"
    )
    assert re.fullmatch(arn_shape, table_arn), (
        f"TableArn is {table_arn!r}, expected "
        f"arn:<partition>:dynamodb:<region>:<account>:table/{table}"
    )
    for name, g in gsis.items():
        want_arn = f"{table_arn}/index/{name}"
        assert g.get("IndexArn") == want_arn, (
            f"{name} IndexArn is {g.get('IndexArn')!r}, expected {want_arn!r}"
        )

    item = {
        "asset": {"S": "cam-3"}, "owner": {"S": "kim"}, "city": {"S": "oslo"},
        "since": {"N": "2019"}, "label": {"S": "lobby"}, "serial": {"S": "x-77"},
    }
    ddb.put_item(TableName=table, Item=item)

    owner_hits = _index_hits(ddb, table, by_owner, "#o = :o", {":o": {"S": "kim"}},
                             {"#o": "owner"})
    assert owner_hits == [{k: item[k] for k in ("asset", "owner")}], (
        f"the KEYS_ONLY index returned {owner_hits!r}; expected the table and index keys only"
    )
    city_hits = _index_hits(ddb, table, by_city, "#c = :c AND #s >= :s",
                            {":c": {"S": "oslo"}, ":s": {"N": "2000"}},
                            {"#c": "city", "#s": "since"})
    assert city_hits == [{k: item[k] for k in ("asset", "city", "since", "label")}], (
        f"the INCLUDE index returned {city_hits!r}; expected keys plus label only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
