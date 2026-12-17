"""update-item-list-append-number-set-value-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-number-set-value-operand-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_NS_OPERAND = (
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
    "operator or function; "
    "operator or function: list_append, operand type: NS"
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


def _remove_table(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    pause = 1.0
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
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    else:
        raise AssertionError(f"table {table} stayed in use through every delete attempt")
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """list_append refuses a Number Set value in either operand position before reading the item,
    so neither a stored nor an absent item changes; the same append with a List value succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-lans-")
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

    stored = {"id": {"S": "readings"}, "samples": {"L": [{"N": "7"}]}}
    ddb.put_item(TableName=table, Item=stored)
    key = {"id": stored["id"]}

    grown = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET samples = list_append(samples, :extra)",
        ExpressionAttributeValues={":extra": {"L": [{"N": "8"}, {"N": "9"}]}},
        ReturnValues="UPDATED_NEW",
    )
    want_samples = {"L": [{"N": "7"}, {"N": "8"}, {"N": "9"}]}
    assert grown.get("Attributes") == {"samples": want_samples}, (
        f"appending a List value returned {grown.get('Attributes')!r}, expected {want_samples!r}"
    )

    number_set = {":extra": {"NS": ["8", "9"]}}
    for expression in ("SET samples = list_append(samples, :extra)",
                       "SET samples = list_append(:extra, samples)"):
        got = _refusal(lambda e=expression: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=e,
            ExpressionAttributeValues=number_set,
        ))
        assert got == ("ValidationException", _NS_OPERAND), (
            f"{expression!r} with a Number Set value answered {got!r}"
        )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item == {**stored, "samples": want_samples}, (
        f"a refused append changed the stored item: {item!r}"
    )

    ghost = {"id": {"S": "never-written"}}
    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=ghost,
        UpdateExpression="SET samples = list_append(:extra, :extra)",
        ExpressionAttributeValues=number_set,
    ))
    assert got == ("ValidationException", _NS_OPERAND), (
        f"appending two Number Set values on an absent item answered {got!r}"
    )
    absent = ddb.get_item(TableName=table, Key=ghost, ConsistentRead=True)
    assert "Item" not in absent, f"a refused update created an item: {absent.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
