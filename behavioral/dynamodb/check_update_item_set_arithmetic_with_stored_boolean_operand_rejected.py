"""update-item-set-arithmetic-with-stored-boolean-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-arithmetic-with-stored-boolean-operand-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_NOT_NUMERIC = ("ValidationException", "An operand in the update expression has an incorrect data type")


def _rejection_of(call):
    """Code and message of the refusal ``call`` meets; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"UpdateItem was accepted with {answer!r}")


def _remove_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SET + or - with a stored Boolean on either side is refused as a wrong-type operand and
    leaves the item as it was, while the same arithmetic on a stored Number applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-boolmath-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"id": {"S": "flagged-row"}}
    original = {**key, "enabled": {"BOOL": True}, "visits": {"N": "41"}}
    ddb.put_item(TableName=table, Item=original)
    one = {":one": {"N": "1"}}

    def set_expr(expr: str):
        return lambda: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=expr, ExpressionAttributeValues=one
        )

    def current() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})

    got = _rejection_of(set_expr("SET enabled = enabled + :one"))
    assert got == _NOT_NUMERIC, f"stored BOOL + number answered {got!r}"

    got = _rejection_of(set_expr("SET visits = :one - enabled"))
    assert got == _NOT_NUMERIC, f"number - stored BOOL answered {got!r}"

    got = _rejection_of(set_expr("SET visits = visits + :one, enabled = enabled - :one"))
    assert got == _NOT_NUMERIC, f"a valid + beside a BOOL - answered {got!r}"

    item = current()
    assert item == original, f"refused arithmetic changed the item to {item!r}"

    # Legal neighbour: the identical + and - arithmetic on the stored Number applies.
    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET visits = visits + :one",
                    ExpressionAttributeValues=one)
    item = current()
    assert item["visits"] == {"N": "42"}, f"visits + 1 read back as {item.get('visits')!r}"
    assert item["enabled"] == {"BOOL": True}, f"enabled changed to {item.get('enabled')!r}"

    ddb.update_item(TableName=table, Key=key, UpdateExpression="SET visits = visits - :one",
                    ExpressionAttributeValues=one)
    item = current()
    assert item["visits"] == {"N": "41"}, f"visits - 1 read back as {item.get('visits')!r}"
    assert item["enabled"] == {"BOOL": True}, f"enabled changed to {item.get('enabled')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
