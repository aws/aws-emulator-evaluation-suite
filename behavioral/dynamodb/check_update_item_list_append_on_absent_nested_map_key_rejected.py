"""update-item-list-append-on-absent-nested-map-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-on-absent-nested-map-key-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_MISSING = "The provided expression refers to an attribute that does not exist in the item"


def _seconds_for_wait(ctx) -> float:
    """A table wait's allowance: the runner's time left minus a teardown reserve, 30 to 240 s."""
    left = ctx.time_left()
    return 240.0 if left is None else max(30.0, min(240.0, left - 45.0))


def _table_ready(ctx, ddb, name: str) -> None:
    """Return once DescribeTable says ACTIVE; raise if the allowance runs out first."""
    give_up = time.monotonic() + _seconds_for_wait(ctx)
    while True:
        if ddb.describe_table(TableName=name)["Table"]["TableStatus"] == "ACTIVE":
            return
        if time.monotonic() > give_up:
            raise AssertionError(f"table {name!r} never reached ACTIVE")
        time.sleep(1.0)


def _remove_table(ctx, ddb, name: str) -> None:
    """Delete the table, then poll until it is not found; any other error raises."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    give_up = time.monotonic() + _seconds_for_wait(ctx)
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError(f"table {name!r} still described after its delete")
        time.sleep(1.0)


def _rejection(call) -> tuple[str, str]:
    """The ``(code, message)`` of the refused call; if it succeeds, fail quoting its answer."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the update returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """list_append naming a key a stored Map lacks is refused as a missing attribute, while the
    present key appends and an if_not_exists fallback on the absent key seeds it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddb-mapkey-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ctx, ddb, name))
    _table_ready(ctx, ddb, name)

    key = {"pk": {"S": "order-41"}}
    ddb.put_item(TableName=name, Item={**key, "meta": {"M": {"steps": {"L": [{"S": "packed"}]}}}})
    step = {":step": {"L": [{"S": "shipped"}]}}

    ddb.update_item(
        TableName=name, Key=key, UpdateExpression="SET meta.steps = list_append(meta.steps, :step)",
        ExpressionAttributeValues=step,
    )
    two_steps = {"L": [{"S": "packed"}, {"S": "shipped"}]}
    first = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    assert first["meta"] == {"M": {"steps": two_steps}}, (
        f"appending to the present key meta.steps left meta as {first['meta']!r}"
    )

    code, message = _rejection(lambda: ddb.update_item(
        TableName=name, Key=key, UpdateExpression="SET meta.notes = list_append(meta.notes, :step)",
        ExpressionAttributeValues=step,
    ))
    assert (code, message) == ("ValidationException", _MISSING), (
        f"list_append on the absent key meta.notes answered {code!r}: {message!r}"
    )
    untouched = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    assert untouched == {**key, "meta": {"M": {"steps": two_steps}}}, (
        f"the refused append changed the item to {untouched!r}"
    )

    ddb.update_item(
        TableName=name, Key=key,
        UpdateExpression="SET meta.notes = list_append(if_not_exists(meta.notes, :none), :step)",
        ExpressionAttributeValues={**step, ":none": {"L": []}},
    )
    final = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    want = {"M": {"steps": two_steps, "notes": {"L": [{"S": "shipped"}]}}}
    assert final["meta"] == want, (
        f"seeding the absent key through if_not_exists left meta as {final['meta']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
