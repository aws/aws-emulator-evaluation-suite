"""update-condition-ordering-comparator-with-number-set-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-ordering-comparator-with-number-set-operand-rejected"
GROUP = "condition-expression-operands"
SERVICES = ["dynamodb"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional update was expected to fail but succeeded: {answer!r}")


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _wait_active(ctx, ddb, table: str) -> None:
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while (status := ddb.describe_table(TableName=table)["Table"]["TableStatus"]) != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError(f"table stuck in {status!r} instead of ACTIVE")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """<, <=, > and >= refuse a Number Set operand before the item is read, while = accepts it;
    a stored Number Set ordered against a Number is no error but a condition that is false.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-nsord-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _wait_active(ctx, ddb, table)

    key = {"id": {"S": "sizes"}}
    ddb.put_item(TableName=table, Item={**key, "sizes": {"NS": ["3", "7"]}, "rev": {"N": "0"}})

    for op in ("<", "<=", ">", ">="):
        code, message = _refusal(lambda op=op: ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET rev = :next",
            ConditionExpression=f"sizes {op} :bound",
            ExpressionAttributeValues={":next": {"N": "1"}, ":bound": {"NS": ["9"]}},
        ))
        expected = (
            "1 validation error detected: Invalid ConditionExpression: Incorrect operand type "
            f"for operator or function; operator or function: {op}, operand type: NS"
        )
        assert (code, message) == ("ValidationException", expected), (
            f"sizes {op} :bound with an NS bound answered {code!r} {message!r}"
        )

    # With no item under the key a read-first evaluation would fail the condition instead.
    vacant = {"id": {"S": "vacant"}}
    for op in ("<", "<=", ">", ">="):
        code, message = _refusal(lambda op=op: ddb.update_item(
            TableName=table, Key=vacant, UpdateExpression="SET rev = :next",
            ConditionExpression=f"sizes {op} :bound",
            ExpressionAttributeValues={":next": {"N": "1"}, ":bound": {"NS": ["9"]}},
        ))
        expected = (
            "1 validation error detected: Invalid ConditionExpression: Incorrect operand type "
            f"for operator or function; operator or function: {op}, operand type: NS"
        )
        assert (code, message) == ("ValidationException", expected), (
            f"sizes {op} :bound on a key with no item answered {code!r} {message!r}"
        )
    absent = ddb.get_item(TableName=table, Key=vacant, ConsistentRead=True)
    assert "Item" not in absent, f"a refused update created an item: {absent.get('Item')!r}"

    # A stored set ordered against a scalar Number parses, and evaluates false.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET rev = :next",
        ConditionExpression="sizes < :bound",
        ExpressionAttributeValues={":next": {"N": "2"}, ":bound": {"N": "100"}},
    ))
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"sizes < 100 against a stored NS answered {code!r} {message!r}"
    )

    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert held["rev"] == {"N": "0"}, f"a refused conditional update changed rev to {held['rev']!r}"

    # Legal neighbour: equality takes an NS operand and compares sets without order.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET rev = :next",
        ConditionExpression="sizes = :same",
        ExpressionAttributeValues={":next": {"N": "3"}, ":same": {"NS": ["7", "3"]}},
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["rev"] == {"N": "3"}, f"sizes = {{7, 3}} held but rev is {final['rev']!r}"
    assert sorted(final["sizes"]["NS"]) == ["3", "7"], f"sizes changed to {final['sizes']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
