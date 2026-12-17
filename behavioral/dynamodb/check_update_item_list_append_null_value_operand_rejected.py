"""update-item-list-append-null-value-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-null-value-operand-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_NULL_OPERAND = (
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
    "operator or function; operator or function: list_append, operand type: NULL"
)


def _code_and_message(call):
    """What ``call`` was refused with; if it is accepted the check fails naming the reply."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted with {reply!r}; a refusal was expected")


def _delete_table(ddb, table: str) -> None:
    """Delete the table (retrying while it is in use) and wait until it no longer exists."""
    wait = 1.0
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
            time.sleep(wait)
            wait = min(wait * 2, 8.0)
    else:
        raise AssertionError(f"every delete of table {table} answered ResourceInUseException")
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A NULL value is no List to list_append: appending it to a list nested in a map is refused
    and the map keeps its list, while a List holding a NULL element appends at that path.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-lanu-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "order_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "order_id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"order_id": {"S": "o-100"}}
    shipping = {"M": {"events": {"L": [{"S": "packed"}]}, "carrier": {"S": "ground"}}}
    ddb.put_item(TableName=table, Item={**key, "shipping": shipping})

    names = {"#s": "shipping", "#e": "events"}
    got = _code_and_message(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #s.#e = list_append(#s.#e, :gap)",
        ExpressionAttributeNames=names,
        ExpressionAttributeValues={":gap": {"NULL": True}},
    ))
    assert got == ("ValidationException", _NULL_OPERAND), (
        f"list_append(shipping.events, :gap) with a NULL value answered {got!r}"
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item == {**key, "shipping": shipping}, (
        f"the refused nested append changed the item: {item!r}"
    )

    appended = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #s.#e = list_append(#s.#e, :gap)",
        ExpressionAttributeNames=names,
        ExpressionAttributeValues={":gap": {"L": [{"NULL": True}]}},
        ReturnValues="UPDATED_NEW",
    )
    want_events = {"L": [{"S": "packed"}, {"NULL": True}]}
    assert appended.get("Attributes") == {"shipping": {"M": {"events": want_events}}}, (
        f"appending a List holding NULL returned {appended.get('Attributes')!r}"
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    want_item = {**key, "shipping": {"M": {"events": want_events, "carrier": {"S": "ground"}}}}
    assert item == want_item, f"after the List append the item should be {want_item!r}: {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
