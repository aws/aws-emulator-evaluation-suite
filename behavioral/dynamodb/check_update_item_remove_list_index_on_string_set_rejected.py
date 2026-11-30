"""update-item-remove-list-index-on-string-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-remove-list-index-on-string-set-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_INVALID_PATH = "The document path provided in the update expression is invalid for update"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """(code, message) the call is refused with; raises when the call succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted, answering {answer!r}")


def _delete_and_wait(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """`REMOVE s[0]` on a String Set is refused as an invalid document path and leaves the item as it
    was, while the same index removes from a List and `DELETE` removes a member of the set.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rm-ss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _delete_and_wait(ddb, n))
    poll_deadline_s = max(30.0, min(240.0, _time_left(ctx) - 90.0))
    until = time.monotonic() + poll_deadline_s
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > until:
            raise AssertionError(f"table not ACTIVE after {poll_deadline_s:.0f}s")
        time.sleep(2)

    key = {"k": {"S": "row"}}
    original = {
        **key,
        "colors": {"SS": ["amber", "cobalt", "olive"]},
        "steps": {"L": [{"S": "first"}, {"S": "second"}, {"S": "third"}]},
    }
    ddb.put_item(TableName=table, Item=original)

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE colors[0]",
    ))
    assert (code, message) == ("ValidationException", _INVALID_PATH), (
        f"REMOVE colors[0] on a String Set answered {code!r} {message!r}, "
        f"expected ValidationException {_INVALID_PATH!r}"
    )

    untouched = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    colors = untouched["colors"]
    assert set(colors) == {"SS"} and sorted(colors["SS"]) == ["amber", "cobalt", "olive"], (
        f"the refused REMOVE changed the set to {colors!r}"
    )
    assert set(untouched) == set(original) and untouched["steps"] == original["steps"], (
        f"the refused REMOVE changed the item to {untouched!r}"
    )

    # The legal neighbour: the same index form on a List removes the element and shifts the rest.
    shifted = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE steps[0]", ReturnValues="ALL_NEW",
    )["Attributes"]
    assert shifted["steps"] == {"L": [{"S": "second"}, {"S": "third"}]}, (
        f"REMOVE steps[0] on a List left steps={shifted.get('steps')!r}, expected second and third"
    )

    # Removing a member of the set is DELETE with a subset.
    trimmed = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE colors :gone",
        ExpressionAttributeValues={":gone": {"SS": ["amber"]}}, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert sorted(trimmed.get("colors", {}).get("SS", [])) == ["cobalt", "olive"], (
        f"DELETE colors :gone returned {trimmed!r}, expected cobalt and olive"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(final["colors"]["SS"]) == ["cobalt", "olive"] and final["steps"] == shifted["steps"], (
        f"a consistent read after the legal updates returned {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
