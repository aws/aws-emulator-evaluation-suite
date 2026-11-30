"""delete-item-lowercase-conditional-operator-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-lowercase-conditional-operator-rejected"
GROUP = "legacy-conditions"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"DeleteItem was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name):
    """Delete the table and wait until it is gone; only ResourceNotFound counts as gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags(
    "axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """DeleteItem refuses a ConditionalOperator spelled in lowercase, since the enum is
    case-sensitive, and leaves the item in place; the same delete under 'OR' removes it.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-condop-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"id": {"S": "order-7"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "colour": {"S": "teal"}, "size": {"N": "4"}},
    )
    # One condition holds (colour) and one does not (size), so only OR lets the delete through.
    expected = {
        "colour": {"ComparisonOperator": "EQ", "AttributeValueList": [{"S": "teal"}]},
        "size": {"ComparisonOperator": "EQ", "AttributeValueList": [{"N": "9"}]},
    }

    got = _refusal(lambda: ddb.delete_item(
        TableName=table, Key=key, Expected=expected, ConditionalOperator="and",
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'and' at 'conditionalOperator' failed to satisfy "
        "constraint: Member must satisfy enum value set: [AND, OR]",
    ), f"lowercase ConditionalOperator answered {got!r}"

    survivor = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert survivor == {**key, "colour": {"S": "teal"}, "size": {"N": "4"}}, (
        f"the refused delete changed the item; it now reads {survivor!r}"
    )

    under_and = _refusal(lambda: ddb.delete_item(
        TableName=table, Key=key, Expected=expected, ConditionalOperator="AND",
    ))
    assert under_and == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"AND over one true and one false condition answered {under_and!r}"
    )

    removed = ddb.delete_item(
        TableName=table, Key=key, Expected=expected, ConditionalOperator="OR",
        ReturnValues="ALL_OLD",
    )
    assert removed.get("Attributes", {}).get("colour") == {"S": "teal"}, (
        f"the OR delete returned old attributes {removed.get('Attributes')!r}"
    )
    gone = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert gone is None, f"after the OR delete the item still reads {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
