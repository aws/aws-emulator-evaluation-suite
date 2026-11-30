"""update-item-add-refuses-stored-boolean-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-add-refuses-stored-boolean-attribute"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

STORED_TYPE_MESSAGE = "An operand in the update expression has an incorrect data type"
BOOL_OPERAND_MESSAGE = (
    "1 validation error detected: Invalid UpdateExpression: "
    "Incorrect operand type for operator or function; "
    "operator: ADD, operand type: BOOL, typeSet: ALLOWED_FOR_ADD_OPERAND"
)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but succeeded: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _stored(ddb, table: str, key: dict) -> dict:
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """ADD of a number onto a stored BOOL attribute is refused and leaves the item unchanged,
    as is a BOOL ADD operand, while ADD of the same number onto a stored number increments it.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-booladd-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"pk": {"S": "switch"}}
    ddb.put_item(TableName=table, Item={**key, "armed": {"BOOL": False}, "tally": {"N": "4"}})

    # Legal neighbour: the same ADD operand onto a stored number.
    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="ADD tally :three",
        ExpressionAttributeValues={":three": {"N": "3"}},
    )
    assert _stored(ddb, table, key).get("tally") == {"N": "7"}, "ADD 3 onto 4 did not store 7"

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="ADD armed :three",
        ExpressionAttributeValues={":three": {"N": "3"}},
    ))
    assert got == ("ValidationException", STORED_TYPE_MESSAGE), (
        f"ADD onto a stored BOOL: expected {('ValidationException', STORED_TYPE_MESSAGE)!r}, "
        f"got {got!r}"
    )

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="ADD tally :flag",
        ExpressionAttributeValues={":flag": {"BOOL": True}},
    ))
    assert got == ("ValidationException", BOOL_OPERAND_MESSAGE), (
        f"ADD with a BOOL operand: expected {('ValidationException', BOOL_OPERAND_MESSAGE)!r}, "
        f"got {got!r}"
    )

    final = _stored(ddb, table, key)
    assert final.get("armed") == {"BOOL": False}, (
        f"the refused ADD changed armed to {final.get('armed')!r}"
    )
    assert final.get("tally") == {"N": "7"}, (
        f"a refused ADD changed tally to {final.get('tally')!r}; expected the control's 7"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
