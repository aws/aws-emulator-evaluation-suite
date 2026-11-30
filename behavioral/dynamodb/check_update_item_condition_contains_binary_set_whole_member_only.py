"""update-item-condition-contains-binary-set-whole-member-only."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-binary-set-whole-member-only"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_UNMET = ("ConditionalCheckFailedException", "The conditional request failed")


def _refused(call):
    """The (code, message) ``call`` raises; a call that succeeds raises AssertionError."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the update under an unmet condition succeeded: {reply!r}")


def _drop(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains() on a Binary Set holds for a whole member's bytes only: a leading byte run of a
    member, or a String spelling the member's base64, is not a member.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bsmember-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"k": {"S": "digests"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "digests": {"BS": [b"\x01\x02\x03", b"\xfe\xff"]},
        "mark": {"S": "start"},
    })

    def when(condition: str, operand: dict, mark: str):
        return lambda: ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET mark = :m",
            ConditionExpression=condition,
            ExpressionAttributeValues={":x": operand, ":m": {"S": mark}},
        )

    def mark() -> str:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["mark"]["S"]

    got = _refused(when("contains(digests, :x)", {"B": b"\x01\x02"}, "prefix"))
    assert got == _UNMET, f"contains() with a member's leading bytes answered {got!r}"
    assert mark() == "start", f"an unmet contains() left mark={mark()!r}"

    # "AQID" is the base64 text of the member 0x010203.
    got = _refused(when("contains(digests, :x)", {"S": "AQID"}, "base64-text"))
    assert got == _UNMET, f"contains() with a String of the member's base64 answered {got!r}"
    assert mark() == "start", f"an unmet contains() left mark={mark()!r}"

    when("NOT contains(digests, :x)", {"B": b"\x01\x02"}, "not-prefix")()
    assert mark() == "not-prefix", f"NOT contains() of a non-member left mark={mark()!r}"

    when("contains(digests, :x)", {"B": b"\x01\x02\x03"}, "whole")()
    assert mark() == "whole", f"contains() of a whole member left mark={mark()!r}"

    when("contains(digests, :x)", {"B": b"\xfe\xff"}, "second")()
    assert mark() == "second", f"contains() of the other member left mark={mark()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
