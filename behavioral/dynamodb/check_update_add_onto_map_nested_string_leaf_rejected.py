"""update-add-onto-map-nested-string-leaf-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-add-onto-map-nested-string-leaf-rejected"
GROUP = "update-expression-operands"
SERVICES = ["dynamodb"]

BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _refused(call):
    """The (code, message) pair ``call`` is refused with; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateItem was expected to be refused but returned {answer!r}")


def _until_active(ddb, name, budget_s):
    """Read DescribeTable until the table is ACTIVE; raise when ``budget_s`` elapses first."""
    stop = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop(ddb, name, budget_s):
    """Delete the table and read until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name!r} still listed {budget_s:.0f}s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ADD of a Number onto a map member stored as a String is refused and the whole update,
    including a valid ADD beside it, is not applied; ADD onto the Number member increments it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-addleaf-")
    budget_s = max(30.0, (ctx.time_left() or 300.0) - 60.0)

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop(ddb, name, budget_s))
    _until_active(ddb, table, budget_s)

    key = {"acct": {"S": "ledger-7"}}
    stored = {
        **key,
        "stat_map": {"M": {"tier_name": {"S": "gold"}, "hit_count": {"N": "4"}}},
        "run_total": {"N": "10"},
    }
    ddb.put_item(TableName=table, Item=stored)

    got = _refused(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD stat_map.tier_name :n, run_total :n",
        ExpressionAttributeValues={":n": {"N": "2"}},
    ))
    assert got == ("ValidationException", BAD_OPERAND), (
        f"'ADD stat_map.tier_name :n, run_total :n' with stat_map.tier_name stored as S answered {got!r}, expected "
        f"('ValidationException', {BAD_OPERAND!r})"
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == stored, f"item after the refused ADD is {item!r}, expected {stored!r}"

    # Legal neighbour: the same nested ADD onto the Number member of the map applies.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD stat_map.hit_count :n, run_total :n",
        ExpressionAttributeValues={":n": {"N": "2"}},
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want = {**key, "stat_map": {"M": {"tier_name": {"S": "gold"}, "hit_count": {"N": "6"}}}, "run_total": {"N": "12"}}
    assert final == want, f"item after 'ADD stat_map.hit_count :n, run_total :n' is {final!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
