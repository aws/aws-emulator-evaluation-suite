"""update-item-condition-contains-on-string-with-number-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-string-with-number-operand-rejected"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _guarded_delete(undo, *gone_codes: str):
    """Cleanup that calls ``undo``; it returns quietly only when AWS says the thing is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until_active(ddb, ctx, table: str) -> None:
    """Poll DescribeTable until the table is ACTIVE, inside the time the check has left."""
    limit = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"table {table!r} still {status!r} when the wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains on a String attribute takes a String operand: digits sent as a Number never match
    the text that holds them, so the UpdateItem is refused, while the same digits as a String apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-csn-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded_delete(lambda: ddb.delete_table(TableName=table),
                                   "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"pk": {"S": "order-1"}}
    ddb.put_item(TableName=table, Item={
        **key, "ref": {"S": "INV-2024-77"}, "state": {"S": "open"},
    })

    def close(needle: dict):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET #s = :closed",
            ConditionExpression="contains(#r, :needle)",
            ExpressionAttributeNames={"#s": "state", "#r": "ref"},
            ExpressionAttributeValues={":closed": {"S": "closed"}, ":needle": needle},
            ReturnValues="UPDATED_NEW",
        )

    got = _refusal(lambda: close({"N": "2024"}))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains on a String with a Number operand answered {got!r}"
    )
    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged["state"] == {"S": "open"}, (
        f"state is {unchanged['state']!r} after the refused write; expected it still open"
    )

    applied = close({"S": "2024"})
    assert applied["Attributes"] == {"state": {"S": "closed"}}, (
        f"contains with the String operand returned {applied.get('Attributes')!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "ref": {"S": "INV-2024-77"}, "state": {"S": "closed"}}, (
        f"the item read back as {final!r} after the String-operand write"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
