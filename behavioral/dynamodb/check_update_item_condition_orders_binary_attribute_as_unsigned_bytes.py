"""update-item-condition-orders-binary-attribute-as-unsigned-bytes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-orders-binary-attribute-as-unsigned-bytes"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_NOT_MET = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; a success raises naming the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the conditional update was expected to fail but returned {answer!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """<, <=, > and >= on a stored Binary attribute compare bytes as unsigned values, a strict
    prefix ordering first; a holding comparison applies the update and a failing one changes nothing.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-binorder-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "sig"}}
    stored = b"\x80\x01"
    ddb.put_item(TableName=table, Item={**key, "sig": {"B": stored}, "mark": {"S": "start"}})

    def guarded(condition: str, bound: bytes, label: str):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET mark = :label",
            ConditionExpression=condition,
            ExpressionAttributeValues={":bound": {"B": bound}, ":label": {"S": label}},
        )

    def mark() -> str:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["mark"]["S"]

    # 0x80 sorts above 0x7f only when bytes are unsigned; a stored value sorts after its own prefix.
    holding = [
        ("sig > :bound", b"\x7f\xff", "gt-unsigned"),
        ("sig >= :bound", b"\x80", "ge-prefix"),
        ("sig < :bound", b"\x80\x01\x00", "lt-extension"),
        ("sig <= :bound", stored, "le-equal"),
        ("sig >= :bound", stored, "ge-equal"),
    ]
    failing = [
        ("sig < :bound", b"\x7f\xff"),
        ("sig <= :bound", b"\x80"),
        ("sig > :bound", b"\x80\x01\x00"),
        ("sig >= :bound", b"\x81"),
        ("sig < :bound", stored),
    ]
    for (condition, bound, label), (bad_condition, bad_bound) in zip(holding, failing):
        guarded(condition, bound, label)
        seen = mark()
        assert seen == label, f"{condition!r} with {bound!r} against {stored!r} left mark {seen!r}, expected {label!r}"
        got = _refusal(lambda c=bad_condition, b=bad_bound: guarded(c, b, "must-not-land"))
        assert got == _NOT_MET, f"{bad_condition!r} with {bad_bound!r} against {stored!r} gave {got!r}, expected {_NOT_MET!r}"
        after = mark()
        assert after == label, f"the failed {bad_condition!r} changed mark from {label!r} to {after!r}"

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["sig"] == {"B": stored}, f"the compared attribute read back as {item['sig']!r}, expected {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
