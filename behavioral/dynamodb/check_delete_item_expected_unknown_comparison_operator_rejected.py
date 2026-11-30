"""delete-item-expected-unknown-comparison-operator-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-expected-unknown-comparison-operator-rejected"
GROUP = "legacy-conditions"
SERVICES = ["dynamodb"]

_TABLE_GONE_WAIT_S = 120.0


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": int(_TABLE_GONE_WAIT_S / 2)}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteItem whose legacy Expected condition names an operator outside the ComparisonOperator
    enum is refused before evaluation and the item survives; the same condition with EQ deletes it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ExpectedAttributeValue.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-expop-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "orderId", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "orderId", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"orderId": {"S": "order-17"}}
    ddb.put_item(TableName=table, Item={**key, "phase": {"S": "packed"}, "qty": {"N": "3"}})

    code, message = _refusal(lambda: ddb.delete_item(
        TableName=table,
        Key=key,
        Expected={"phase": {"ComparisonOperator": "EQUALS", "AttributeValueList": [{"S": "packed"}]}},
    ))
    expected_message = (
        "1 validation error detected: Value 'EQUALS' at 'expected.phase.member.comparisonOperator' "
        "failed to satisfy constraint: Member must satisfy enum value set: "
        "[IN, NULL, BETWEEN, LT, NOT_CONTAINS, EQ, GT, NOT_NULL, NE, LE, BEGINS_WITH, GE, CONTAINS]"
    )
    assert (code, message) == ("ValidationException", expected_message), (
        f"an unknown ComparisonOperator gave {(code, message)!r}, expected "
        f"{('ValidationException', expected_message)!r}"
    )

    survivor = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert survivor == {**key, "phase": {"S": "packed"}, "qty": {"N": "3"}}, (
        f"the refused delete changed the item; a consistent read now returns {survivor!r}"
    )

    deleted = ddb.delete_item(
        TableName=table,
        Key=key,
        Expected={"phase": {"ComparisonOperator": "EQ", "AttributeValueList": [{"S": "packed"}]}},
        ReturnValues="ALL_OLD",
    )
    assert deleted.get("Attributes") == survivor, (
        f"the EQ-conditioned delete returned old attributes {deleted.get('Attributes')!r}, "
        f"expected {survivor!r}"
    )

    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert "Item" not in after, f"the item is still readable after the EQ delete: {after['Item']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
