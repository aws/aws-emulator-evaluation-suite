"""transact-write-items-remove-list-indexes-shift-the-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-remove-list-indexes-shift-the-list"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]


def _strings(attr):
    """The S members of a List attribute, in order; fails on any other shape."""
    assert set(attr) == {"L"}, f"expected a list, got {attr!r}"
    out = []
    for element in attr["L"]:
        assert set(element) == {"S"}, f"expected a string element, got {element!r}"
        out.append(element["S"])
    return out


def _delete_and_wait(ddb, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit = time.monotonic() + 120
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"table {table} had not gone two minutes after its delete")
        time.sleep(2)


def _until_active(ddb, ctx, table):
    left = ctx.time_left()
    limit = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 90.0)))
    while True:
        state = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if state == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"table remained {state!r} at its deadline")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """REMOVE of list indexes inside a TransactWriteItems Update resolves each index against the
    list as stored, then closes the gaps; an index past the end removes nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-txrm-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_and_wait(ddb, t))
    _until_active(ddb, ctx, table)

    route = {"pk": {"S": "route"}}
    queue = {"pk": {"S": "queue"}}
    ddb.put_item(TableName=table, Item={
        **route, "stops": {"L": [{"S": s} for s in ("depot", "mill", "quay", "yard", "gate")]},
    })
    ddb.put_item(TableName=table, Item={
        **queue, "jobs": {"L": [{"S": s} for s in ("first", "second", "third")]},
    })

    ddb.transact_write_items(TransactItems=[
        {"Update": {"TableName": table, "Key": route,
                    "UpdateExpression": "REMOVE stops[1], stops[3]"}},
        {"Update": {"TableName": table, "Key": queue,
                    "UpdateExpression": "REMOVE #j[0] SET done = :one",
                    "ExpressionAttributeNames": {"#j": "jobs"},
                    "ExpressionAttributeValues": {":one": {"N": "1"}}}},
    ])

    stops = _strings(ddb.get_item(TableName=table, Key=route, ConsistentRead=True)["Item"]["stops"])
    assert stops == ["depot", "quay", "gate"], (
        f"REMOVE stops[1], stops[3] left {stops!r}, expected ['depot', 'quay', 'gate']"
    )
    moved = ddb.get_item(TableName=table, Key=queue, ConsistentRead=True)["Item"]
    assert _strings(moved["jobs"]) == ["second", "third"] and moved["done"] == {"N": "1"}, (
        f"REMOVE #j[0] SET done = :one left {moved!r}"
    )

    ddb.transact_write_items(TransactItems=[
        {"Update": {"TableName": table, "Key": route,
                    "UpdateExpression": "REMOVE stops[7]"}},
        {"Update": {"TableName": table, "Key": queue,
                    "UpdateExpression": "REMOVE jobs[1]"}},
    ])

    beyond = _strings(ddb.get_item(TableName=table, Key=route, ConsistentRead=True)["Item"]["stops"])
    assert beyond == ["depot", "quay", "gate"], (
        f"REMOVE stops[7] on a three-element list changed it to {beyond!r}"
    )
    last = _strings(ddb.get_item(TableName=table, Key=queue, ConsistentRead=True)["Item"]["jobs"])
    assert last == ["second"], f"REMOVE jobs[1] in the same transaction left {last!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
