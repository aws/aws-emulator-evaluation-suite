"""update-item-delete-boolean-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-delete-boolean-value-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_DELETE_BOOL = (
    "ValidationException",
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for operator "
    "or function; operator: DELETE, operand type: BOOL, typeSet: ALLOWED_FOR_DELETE_OPERAND",
)


def _budget(ctx, fallback: float = 300.0) -> float:
    remaining = ctx.time_left()
    return fallback if remaining is None else remaining


def _code_and_message(call) -> tuple[str, str]:
    """The refusal ``call`` raises as (code, message); success raises naming the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"DELETE was expected to be refused, yet it answered {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DELETE with a BOOL value is refused as a wrong operand type, against a stored String Set and
    a stored BOOL alike, and changes nothing; a String Set value removes exactly its members.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-delbool-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _remove_table(ddb, name))
    ddb.get_waiter("table_exists").wait(
        TableName=table,
        WaiterConfig={"Delay": 2, "MaxAttempts": max(15, min(120, int((_budget(ctx) - 150) / 2)))},
    )

    key = {"id": {"S": "flags"}}
    seed = {**key, "labels": {"SS": ["north", "south", "west"]}, "enabled": {"BOOL": True}}
    ddb.put_item(TableName=table, Item=seed)

    def delete(path: str, value: dict):
        return lambda: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=f"DELETE {path} :v",
            ExpressionAttributeValues={":v": value}, ReturnValues="UPDATED_NEW",
        )

    got = _code_and_message(delete("labels", {"BOOL": True}))
    assert got == _DELETE_BOOL, f"DELETE of a BOOL value from a String Set answered {got!r}"
    got = _code_and_message(delete("enabled", {"BOOL": True}))
    assert got == _DELETE_BOOL, f"DELETE of a BOOL value from a stored BOOL answered {got!r}"

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert set(stored) == set(seed) and stored["enabled"] == {"BOOL": True}, (
        f"the refused DELETE updates changed the item to {stored!r}"
    )
    assert sorted(stored["labels"]["SS"]) == ["north", "south", "west"], (
        f"the refused DELETE updates changed labels to {stored['labels']!r}"
    )

    # The legal neighbour: a String Set value subtracts its members from the stored set.
    left = delete("labels", {"SS": ["south", "absent-member"]})()["Attributes"]
    assert sorted(left["labels"]["SS"]) == ["north", "west"], (
        f"DELETE of a String Set value returned labels={left.get('labels')!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(final["labels"]["SS"]) == ["north", "west"], f"labels read back {final['labels']!r}"
    assert final["enabled"] == {"BOOL": True}, f"enabled read back {final['enabled']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
