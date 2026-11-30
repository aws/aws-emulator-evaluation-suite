"""update-item-condition-begins-with-binary-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-binary-set-operand-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with refuses a Binary Set prefix operand and leaves the item untouched, while the
    same bytes as a single Binary operand are accepted and apply the update.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwbs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "blob-row"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "payload": {"B": b"\x01\x02\x03\x04"}, "hits": {"N": "0"}},
    )

    def bump(operand: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD hits :one",
            ConditionExpression="begins_with(payload, :pre)",
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": operand},
        )

    def hits() -> str:
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["hits"]["N"]

    # A set holding the matching prefix is not a prefix: the expression is refused as typed.
    got = _refusal(lambda: bump({"BS": [b"\x01\x02"]}))
    assert got == (
        "ValidationException",
        "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
        "operator or function; operator or function: begins_with, operand type: BS",
    ), f"begins_with with a Binary Set operand answered {got!r}"
    assert hits() == "0", f"the refused update moved hits to {hits()!r}, expected '0'"

    # The legal neighbour: the same two bytes as one Binary value match and the ADD applies.
    bump({"B": b"\x01\x02"})
    assert hits() == "1", f"a matching Binary prefix left hits at {hits()!r}, expected '1'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
