"""update-item-list-append-binary-set-value-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-binary-set-value-operand-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_BS_OPERAND = (
    "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
    "operator or function; operator or function: list_append, operand type: BS"
)


def _rejection(call):
    """(code, message) of the refused ``call``; acceptance fails the check with the reply."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected, the update answered {reply!r}")


def _teardown_table(ddb, table: str) -> None:
    """Delete the table once it accepts the delete, then wait for it to disappear."""
    backoff = 1.0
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
            time.sleep(backoff)
            backoff = min(backoff * 2, 8.0)
    else:
        raise AssertionError(f"table {table} never accepted DeleteTable")
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A Binary Set value given to list_append refuses the whole update, so a REMOVE in the same
    request is not applied; the same request with a List of Binary values applies both clauses.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-labs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "blob_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "blob_id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _teardown_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"blob_id": {"S": "chunks"}}
    original = {**key, "parts": {"L": [{"B": b"\x00\x01"}]}, "draft": {"BOOL": True}}
    ddb.put_item(TableName=table, Item=original)

    expression = "SET parts = list_append(parts, :more) REMOVE draft"
    got = _rejection(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression=expression,
        ExpressionAttributeValues={":more": {"BS": [b"\x02", b"\x03"]}},
    ))
    assert got == ("ValidationException", _BS_OPERAND), (
        f"{expression!r} with a Binary Set value answered {got!r}"
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item == original, f"the refused update changed the item: {item!r}"

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression=expression,
        ExpressionAttributeValues={":more": {"L": [{"B": b"\x02"}, {"B": b"\x03"}]}},
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    want = {**key, "parts": {"L": [{"B": b"\x00\x01"}, {"B": b"\x02"}, {"B": b"\x03"}]}}
    assert item == want, f"the List append with REMOVE should leave {want!r}, read {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
