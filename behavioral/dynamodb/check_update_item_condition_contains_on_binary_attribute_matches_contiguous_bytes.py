"""update-item-condition-contains-on-binary-attribute-matches-contiguous-bytes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-binary-attribute-matches-contiguous-bytes"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_BLOB = bytes([0x00, 0x10, 0x20, 0x30, 0x40, 0xFF])


def _teardown(undo, *not_found: str):
    """Run ``undo()``, raising on anything but the table's own not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of ``fn``'s ClientError; a call that succeeds raises with its response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"contains() unexpectedly held and the update ran: {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateItem accepts contains() on a scalar Binary attribute and holds for a contiguous byte run
    or the whole value; bytes only out of sequence, or an absent attribute, fail the condition.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Condition.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-bincontains-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"doc": {"S": "frame-1"}}
    ddb.put_item(TableName=table, Item={**key, "payload": {"B": _BLOB}, "hits": {"N": "0"}})

    def mark(needle: bytes, path: str = "payload"):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="ADD hits :one",
            ConditionExpression="contains(#p, :needle)",
            ExpressionAttributeNames={"#p": path},
            ExpressionAttributeValues={":one": {"N": "1"}, ":needle": {"B": needle}},
            ReturnValues="UPDATED_NEW",
        )

    def hits() -> str:
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        assert item["payload"] == {"B": _BLOB}, f"the Binary payload changed to {item['payload']!r}"
        return item["hits"]["N"]

    inner = mark(bytes([0x20, 0x30]))
    assert inner["Attributes"] == {"hits": {"N": "1"}}, (
        f"contains() with an inner byte run returned {inner['Attributes']!r}"
    )
    whole = mark(_BLOB)
    assert whole["Attributes"] == {"hits": {"N": "2"}}, (
        f"contains() with the whole value returned {whole['Attributes']!r}"
    )

    for label, needle, path in (("non-adjacent bytes", bytes([0x10, 0x30]), "payload"),
                                ("reversed bytes", bytes([0x30, 0x20]), "payload"),
                                ("an absent attribute", bytes([0x20, 0x30]), "thumbnail")):
        got = _rejection(lambda n=needle, p=path: mark(n, p))
        assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
            f"contains() with {label} answered {got!r}"
        )
        count = hits()
        assert count == "2", f"contains() with {label} failed yet the counter reads {count!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
