"""update-item-attribute-not-exists-on-present-binary-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-present-binary-attribute-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_PAYLOAD = bytes([0x00, 0xFF, 0x10, 0x80, 0x7F])


def _gone_ok(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _refusal(fn):
    """Return the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _make_table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-binne-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _gone_ok(lambda n=name: ddb.delete_table(TableName=n), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """attribute_not_exists on a stored Binary attribute is false, so UpdateItem is refused and
    hands back the old bytes; once the attribute is removed the identical update is applied.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = _make_table(ctx, ddb)
    key = {"id": {"S": "blob-holder"}}
    ddb.put_item(TableName=table, Item={**key, "payload": {"B": _PAYLOAD}})

    def guarded_update():
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET stamped = :s",
            ConditionExpression="attribute_not_exists(#p)",
            ExpressionAttributeNames={"#p": "payload"},
            ExpressionAttributeValues={":s": {"S": "first-writer"}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
            ReturnValues="ALL_NEW",
        )

    err = _refusal(guarded_update)
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on a present Binary attribute answered {got!r}"
    )
    old = err.response.get("Item")
    assert old == {**key, "payload": {"B": _PAYLOAD}}, (
        f"the refusal's ALL_OLD item was {old!r}, expected the stored binary item"
    )

    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert held == {**key, "payload": {"B": _PAYLOAD}}, (
        f"after the refused update the item read back as {held!r}"
    )

    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE payload")
    applied = guarded_update()["Attributes"]
    assert applied == {**key, "stamped": {"S": "first-writer"}}, (
        f"with the Binary attribute removed the same update returned {applied!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert final == {**key, "stamped": {"S": "first-writer"}}, (
        f"after the accepted update the item read back as {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
