"""update-if-not-exists-number-set-keeps-existing-and-seeds-absent."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-if-not-exists-number-set-keeps-existing-and-seeds-absent"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _numbers(attr):
    """The members of a number-set attribute as ints; fails on any other type."""
    assert set(attr) == {"NS"}, f"expected a number set, got {attr!r}"
    return {int(n) for n in attr["NS"]}


def _expect_error(call):
    try:
        outcome = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused, yet it returned {outcome!r}")


def _wait_until_active(ddb, ctx, table):
    limit = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"table still {status!r} at the deadline")
        time.sleep(2)


def _remove_table(ddb, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SET x = if_not_exists(x, :ns) keeps a stored number set, seeds an absent one (on an
    existing item and on a new one) as a true set later ADDs merge into, and an empty set default
    is refused.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-inens-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    _wait_until_active(ddb, ctx, table)

    held = {"pk": {"S": "held"}}
    ddb.put_item(TableName=table, Item={**held, "sizes": {"NS": ["3", "5"]}})
    fallback = {":fallback": {"NS": ["10", "20"]}}

    ddb.update_item(
        TableName=table, Key=held,
        UpdateExpression="SET sizes = if_not_exists(sizes, :fallback), "
                         "spare = if_not_exists(spare, :fallback)",
        ExpressionAttributeValues=fallback,
    )
    item = ddb.get_item(TableName=table, Key=held, ConsistentRead=True)["Item"]
    assert _numbers(item["sizes"]) == {3, 5}, (
        f"if_not_exists replaced the stored set: sizes is {item['sizes']!r}, expected {{3, 5}}"
    )
    assert _numbers(item["spare"]) == {10, 20}, (
        f"if_not_exists on an absent attribute stored {item.get('spare')!r}, expected NS {{10, 20}}"
    )

    ddb.update_item(
        TableName=table, Key=held, UpdateExpression="ADD spare :extra",
        ExpressionAttributeValues={":extra": {"NS": ["20", "30"]}},
    )
    merged = ddb.get_item(TableName=table, Key=held, ConsistentRead=True)["Item"]["spare"]
    assert _numbers(merged) == {10, 20, 30}, (
        f"ADD into the seeded set gave {merged!r}, expected the union {{10, 20, 30}}"
    )

    fresh = {"pk": {"S": "fresh"}}
    created = ddb.update_item(
        TableName=table, Key=fresh,
        UpdateExpression="SET sizes = if_not_exists(sizes, :fallback)",
        ExpressionAttributeValues=fallback, ReturnValues="ALL_NEW",
    )["Attributes"]
    assert set(created) == {"pk", "sizes"} and _numbers(created["sizes"]) == {10, 20}, (
        f"if_not_exists on a new item returned {created!r}, expected pk plus NS {{10, 20}}"
    )

    code, message = _expect_error(lambda: ddb.update_item(
        TableName=table, Key=held,
        UpdateExpression="SET other = if_not_exists(other, :none)",
        ExpressionAttributeValues={":none": {"NS": []}},
    ))
    wanted = (
        "1 validation error detected: One or more parameter values were invalid: "
        "An number set  may not be empty"
    )
    assert (code, message) == ("ValidationException", wanted), (
        f"an empty number-set default answered {code!r}: {message!r}; expected {wanted!r}"
    )
    after = ddb.get_item(TableName=table, Key=held, ConsistentRead=True)["Item"]
    assert set(after) == {"pk", "sizes", "spare"}, (
        f"the refused update left attributes {sorted(after)!r}, expected pk, sizes and spare"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
