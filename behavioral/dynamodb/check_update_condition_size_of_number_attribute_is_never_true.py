"""update-condition-size-of-number-attribute-is-never-true."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-size-of-number-attribute-is-never-true"
GROUP = "condition-expression-functions"
SERVICES = ["dynamodb"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _failed_condition(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the condition was expected to be false but the update ran: {answer!r}")


def _delete_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """size() of a Number attribute is accepted but has no value: every comparison on it is
    false, at the digit count too, and its negation holds, while size() of a String counts.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-sizen-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_table(ddb, t))
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError("table did not become ACTIVE")
        time.sleep(2)

    key = {"id": {"S": "meter"}}
    ddb.put_item(TableName=table, Item={**key, "reading": {"N": "12345"},
                                        "label": {"S": "12345"}, "step": {"N": "0"}})

    def bump(condition: str, bound: str, to: str):
        return lambda: ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET step = :to",
            ConditionExpression=condition,
            ExpressionAttributeValues={":to": {"N": to}, ":b": {"N": bound}},
        )

    for condition, bound in (("size(reading) > :b", "0"), ("size(reading) = :b", "5"),
                             ("size(reading) <= :b", "1000")):
        code, message = _failed_condition(bump(condition, bound, "9"))
        assert (code, message) == ("ConditionalCheckFailedException",
                                   "The conditional request failed"), (
            f"{condition} with :b={bound} on a stored Number answered {code!r} {message!r}"
        )
    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged["step"] == {"N": "0"}, f"a false condition still set step {unchanged['step']!r}"

    bump("NOT (size(reading) > :b)", "0", "1")()
    after_not = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_not["step"] == {"N": "1"}, f"NOT (size(reading) > 0) left step {after_not['step']!r}"

    # Neighbour: the same digits held as a String have a size.
    bump("size(label) = :b", "5", "2")()
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["step"] == {"N": "2"}, f"size(label) = 5 on a 5-character String left {final['step']!r}"
    assert final["reading"] == {"N": "12345"}, f"reading changed to {final['reading']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
