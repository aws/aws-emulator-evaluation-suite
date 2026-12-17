"""delete-item-condition-in-with-101-operands-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-condition-in-with-101-operands-rejected"
GROUP = "expression-limits"
SERVICES = ["dynamodb"]

_TOO_MANY = (
    "ValidationException",
    "1 validation error detected: Invalid ConditionExpression: "
    "The IN operator is provided with too many operands; number of operands: 101",
)
_NOT_MET = ("ConditionalCheckFailedException", "The conditional request failed")


def _refusal(call) -> tuple:
    """Return the (code, message) pair ``call`` is refused with; raise if it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _membership(count: int, last: str) -> tuple:
    """``#st IN (...)`` over ``count`` placeholders; only the final one holds ``last``."""
    values = {f":c{i}": {"S": f"stage-{i}"} for i in range(count - 1)}
    values[f":c{count - 1}"] = {"S": last}
    return "#st IN (" + ", ".join(values) + ")", values


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteItem condition whose IN lists 101 operands is refused and the item survives,
    while 100 operands are evaluated: no match keeps the item, a match on the 100th deletes it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-incap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    deadline = time.monotonic() + 120
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        assert time.monotonic() < deadline, "the table did not become ACTIVE within 120 s"
        time.sleep(2)

    key = {"pk": {"S": "order-7"}}
    item = {**key, "status": {"S": "packed"}}
    ddb.put_item(TableName=table, Item=item)
    names = {"#st": "status"}

    expr, values = _membership(101, "packed")
    got = _refusal(lambda: ddb.delete_item(
        TableName=table, Key=key, ConditionExpression=expr,
        ExpressionAttributeNames=names, ExpressionAttributeValues=values,
    ))
    assert got == _TOO_MANY, f"a 101-operand IN answered {got!r}, expected {_TOO_MANY!r}"
    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == item, f"after the refused delete the item read back as {kept!r}"

    expr, values = _membership(100, "shipped")
    got = _refusal(lambda: ddb.delete_item(
        TableName=table, Key=key, ConditionExpression=expr,
        ExpressionAttributeNames=names, ExpressionAttributeValues=values,
    ))
    assert got == _NOT_MET, f"a 100-operand IN with no match answered {got!r}, expected {_NOT_MET!r}"
    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == item, f"after the failed condition the item read back as {kept!r}"

    expr, values = _membership(100, "packed")
    gone = ddb.delete_item(
        TableName=table, Key=key, ConditionExpression=expr,
        ExpressionAttributeNames=names, ExpressionAttributeValues=values, ReturnValues="ALL_OLD",
    )
    assert gone.get("Attributes") == item, f"the delete returned {gone.get('Attributes')!r}"
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in after, f"the deleted item still reads back as {after['Item']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
