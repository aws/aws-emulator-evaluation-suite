"""update-item-list-append-boolean-value-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-boolean-value-operand-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_BOOL_OPERAND = (
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
    "operator or function; operator or function: list_append, operand type: BOOL"
)


def _refused(call):
    """The refusal ``call`` raises as (code, message); an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the update returned {reply!r}")


def _drop(ddb, table: str) -> None:
    """Delete the table, backing off while it is still settling, then wait until it is gone."""
    delay = 1.0
    for _ in range(8):
        try:
            ddb.delete_table(TableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    else:
        raise AssertionError(f"table {table} could not be deleted while it stayed in use")
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A Boolean value given to list_append is refused, alone or beside a valid SET action, and
    nothing in that request is written; a one-element List holding the Boolean appends.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-labo-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "device", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "device", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"device": {"S": "switch-a"}}
    ddb.put_item(TableName=table, Item={**key, "toggles": {"L": [{"BOOL": False}]}})

    wrapped = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET toggles = list_append(toggles, :on)",
        ExpressionAttributeValues={":on": {"L": [{"BOOL": True}]}},
        ReturnValues="ALL_NEW",
    )
    after_control = {**key, "toggles": {"L": [{"BOOL": False}, {"BOOL": True}]}}
    assert wrapped.get("Attributes") == after_control, (
        f"appending a List holding true returned {wrapped.get('Attributes')!r}"
    )

    bare = {":on": {"BOOL": True}}
    got = _refused(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET toggles = list_append(toggles, :on)",
        ExpressionAttributeValues=bare,
    ))
    assert got == ("ValidationException", _BOOL_OPERAND), (
        f"list_append(toggles, :on) with a bare Boolean answered {got!r}"
    )

    got = _refused(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET label = :name, toggles = list_append(:on, toggles)",
        ExpressionAttributeValues={**bare, ":name": {"S": "hallway"}},
    ))
    assert got == ("ValidationException", _BOOL_OPERAND), (
        f"a SET with a valid action and a Boolean list_append operand answered {got!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item == after_control, (
        f"after two refused updates the item should be {after_control!r}, read {item!r}"
    )

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET label = :name",
        ExpressionAttributeValues={":name": {"S": "hallway"}},
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item == {**after_control, "label": {"S": "hallway"}}, (
        f"the valid SET alone should write label, read {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
