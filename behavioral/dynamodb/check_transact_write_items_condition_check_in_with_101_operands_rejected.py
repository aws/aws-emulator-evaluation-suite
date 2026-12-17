"""transact-write-items-condition-check-in-with-101-operands-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-condition-check-in-with-101-operands-rejected"
GROUP = "expression-limits"
SERVICES = ["dynamodb"]

_TOO_MANY = (
    "ValidationException",
    "Invalid ConditionExpression: "
    "The IN operator is provided with too many operands; number of operands: 101",
)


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


def _tiers(count: int) -> tuple:
    """``tier IN (...)`` over ``count`` placeholders, the first of which is ``gold``."""
    values = {":t0": {"S": "gold"}}
    values.update({f":t{i}": {"S": f"tier-{i}"} for i in range(1, count)})
    return "tier IN (" + ",".join(values) + ")", values


def _transaction(table: str, receipt: str, count: int) -> list:
    """A Put of a new receipt guarded by a ConditionCheck whose IN has ``count`` operands."""
    expr, values = _tiers(count)
    return [
        {"Put": {"TableName": table, "Item": {"pk": {"S": receipt}, "amount": {"N": "40"}}}},
        {"ConditionCheck": {
            "TableName": table, "Key": {"pk": {"S": "account"}},
            "ConditionExpression": expr, "ExpressionAttributeValues": values,
        }},
    ]


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems ConditionCheck whose IN lists 101 operands refuses the whole request,
    so its Put stores nothing, while the same transaction with 100 operands commits the Put.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txin-")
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

    ddb.put_item(TableName=table, Item={"pk": {"S": "account"}, "tier": {"S": "gold"}})

    got = _refusal(lambda: ddb.transact_write_items(TransactItems=_transaction(table, "receipt-a", 101)))
    assert got == _TOO_MANY, f"a 101-operand IN in a ConditionCheck answered {got!r}, expected {_TOO_MANY!r}"
    absent = ddb.get_item(TableName=table, Key={"pk": {"S": "receipt-a"}}, ConsistentRead=True)
    assert "Item" not in absent, f"the refused transaction still stored {absent['Item']!r}"

    ddb.transact_write_items(TransactItems=_transaction(table, "receipt-b", 100))
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": "receipt-b"}}, ConsistentRead=True).get("Item")
    assert stored == {"pk": {"S": "receipt-b"}, "amount": {"N": "40"}}, (
        f"the 100-operand transaction stored {stored!r}, expected the receipt with amount 40"
    )
    absent = ddb.get_item(TableName=table, Key={"pk": {"S": "receipt-a"}}, ConsistentRead=True)
    assert "Item" not in absent, f"the refused receipt appeared later as {absent['Item']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
