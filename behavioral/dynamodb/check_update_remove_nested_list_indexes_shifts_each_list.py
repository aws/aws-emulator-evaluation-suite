"""update-remove-nested-list-indexes-shifts-each-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-remove-nested-list-indexes-shifts-each-list"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _plain(value):
    """A DynamoDB list/map/string value as plain Python, so whole documents compare at once."""
    (kind, inner), = value.items()
    if kind == "L":
        return [_plain(v) for v in inner]
    if kind == "M":
        return {k: _plain(v) for k, v in inner.items()}
    assert kind == "S", f"unexpected attribute type {kind!r} in {value!r}"
    return inner


def _lst(*names):
    return {"L": [{"S": n} for n in names]}


def _failure(call):
    try:
        result = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the update should have been refused; it returned {result!r}")


def _ready(ddb, ctx, table):
    stop = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table not ACTIVE before the deadline: {status!r}")
        time.sleep(2)


def _discard(ddb, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """REMOVE on list indexes reached through a map key and through an outer list index deletes
    each element and closes the gap in its own list; overlapping index paths are refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-rmnest-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _discard(ddb, table))
    _ready(ddb, ctx, table)

    key = {"doc": {"S": "layout"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "shelf": {"M": {"bins": _lst("n0", "n1", "n2", "n3")}},
        "grid": {"L": [_lst("r0c0", "r0c1", "r0c2"), _lst("r1c0", "r1c1")]},
    })

    def read():
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return {k: _plain(v) for k, v in item.items()}

    old = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="REMOVE shelf.bins[1], shelf.bins[3], grid[0][2], grid[1][0]",
        ReturnValues="ALL_OLD",
    )["Attributes"]
    assert _plain(old["grid"]) == [["r0c0", "r0c1", "r0c2"], ["r1c0", "r1c1"]], (
        f"ALL_OLD reported grid as {_plain(old['grid'])!r}, not the pre-update value"
    )
    want = {
        "doc": "layout",
        "shelf": {"bins": ["n0", "n2"]},
        "grid": [["r0c0", "r0c1"], ["r1c1"]],
    }
    got = read()
    assert got == want, f"after the nested REMOVE the item is {got!r}, expected {want!r}"

    code, message = _failure(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE grid[0], grid[0][1]",
    ))
    overlap = (
        "1 validation error detected: Invalid UpdateExpression: Two document paths overlap with each other; must remove or "
        "rewrite one of these paths; path one: [grid, [0]], path two: [grid, [0], [1]]"
    )
    assert (code, message) == ("ValidationException", overlap), (
        f"overlapping REMOVE paths answered {code!r}: {message!r}; expected {overlap!r}"
    )
    unchanged = read()
    assert unchanged == want, f"the refused REMOVE changed the item to {unchanged!r}"

    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE grid[0]")
    last = read()
    assert last["grid"] == [["r1c1"]], (
        f"removing a whole inner list left grid as {last['grid']!r}, expected [['r1c1']]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
