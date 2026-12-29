"""multi-attribute-gsi-membership-follows-updates-to-one-key-attribute."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multi-attribute-gsi-membership-follows-updates-to-one-key-attribute"
GROUP = "multi-attribute-index"
SERVICES = ["dynamodb"]

_INDEX = "by-team-season"


def _teardown_table(ddb, name):
    """Delete ``name`` and wait until it is gone; only ResourceNotFound means already deleted."""
    def undo() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )
    return undo


def _until(ctx, read, done, what):
    """Re-read until ``done(value)``; raises naming the last value when the deadline passes."""
    left = ctx.time_left()
    left = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + left
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {left:.0f}s; last read {value!r}")
        time.sleep(1)


def _members(ddb, table, team, season):
    """(id, week) pairs in the index partition (team, season), in index order."""
    out, start = [], None
    while True:
        kw = {"ExclusiveStartKey": start} if start else {}
        page = ddb.query(
            TableName=table, IndexName=_INDEX,
            KeyConditionExpression="team = :t AND season = :s",
            ExpressionAttributeValues={":t": {"S": team}, ":s": {"N": season}}, **kw,
        )
        out += [(i["id"]["S"], i["week"]["N"]) for i in page["Items"]]
        start = page.get("LastEvaluatedKey")
        if not start:
            return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Removing one partition-key attribute of a multi-attribute GSI drops the item from the index,
    changing it moves the item between partitions, and changing a sort-key attribute reorders it.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddbmember-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "id", "AttributeType": "S"},
            {"AttributeName": "team", "AttributeType": "S"},
            {"AttributeName": "season", "AttributeType": "N"},
            {"AttributeName": "week", "AttributeType": "N"},
            {"AttributeName": "venue", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [
                {"AttributeName": "team", "KeyType": "HASH"},
                {"AttributeName": "season", "KeyType": "HASH"},
                {"AttributeName": "week", "KeyType": "RANGE"},
                {"AttributeName": "venue", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "ALL"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    def put(id_, season, week):
        ddb.put_item(TableName=table, Item={
            "id": {"S": id_}, "team": {"S": "otters"}, "season": {"N": season},
            "week": {"N": week}, "venue": {"S": "home"},
        })

    put("match-1", "2024", "5")
    put("match-2", "2025", "3")
    put("match-3", "2025", "7")
    _until(ctx, lambda: _members(ddb, table, "otters", "2024"), lambda m: m == [("match-1", "5")],
           "match-1 appearing in the 2024 partition")
    _until(ctx, lambda: _members(ddb, table, "otters", "2025"),
           lambda m: m == [("match-2", "3"), ("match-3", "7")], "the 2025 partition holding two items")

    ddb.update_item(TableName=table, Key={"id": {"S": "match-1"}}, UpdateExpression="REMOVE season")
    _until(ctx, lambda: _members(ddb, table, "otters", "2024"), lambda m: m == [],
           "match-1 leaving the index once season is removed")
    stored = ddb.get_item(TableName=table, Key={"id": {"S": "match-1"}}, ConsistentRead=True)["Item"]
    assert "season" not in stored and stored["team"] == {"S": "otters"}, (
        f"the base item after REMOVE season reads {stored!r}"
    )
    still = _members(ddb, table, "otters", "2025")
    assert still == [("match-2", "3"), ("match-3", "7")], f"the 2025 partition changed to {still!r}"

    # Restoring the attribute puts the item back in its partition, so the move below starts there.
    ddb.update_item(
        TableName=table, Key={"id": {"S": "match-1"}},
        UpdateExpression="SET season = :s", ExpressionAttributeValues={":s": {"N": "2024"}},
    )
    _until(ctx, lambda: _members(ddb, table, "otters", "2024"), lambda m: m == [("match-1", "5")],
           "match-1 returning to the 2024 partition once season is set again")

    # Changing the partition-key attribute moves the item: it joins 2025 between its peers.
    ddb.update_item(
        TableName=table, Key={"id": {"S": "match-1"}},
        UpdateExpression="SET season = :s", ExpressionAttributeValues={":s": {"N": "2025"}},
    )
    want = [("match-2", "3"), ("match-1", "5"), ("match-3", "7")]
    _until(ctx, lambda: _members(ddb, table, "otters", "2025"), lambda m: m == want,
           "match-1 joining the 2025 partition in week order")
    _until(ctx, lambda: _members(ddb, table, "otters", "2024"), lambda m: m == [],
           "match-1 leaving the 2024 partition after season changes")

    # Changing a sort-key attribute reorders the item within its partition.
    ddb.update_item(
        TableName=table, Key={"id": {"S": "match-1"}},
        UpdateExpression="SET week = :w", ExpressionAttributeValues={":w": {"N": "9"}},
    )
    reordered = [("match-2", "3"), ("match-3", "7"), ("match-1", "9")]
    _until(ctx, lambda: _members(ddb, table, "otters", "2025"), lambda m: m == reordered,
           "match-1 moving to the end of the 2025 partition after week changes")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
