"""update-item-attribute-not-exists-on-false-bool-set-once-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-false-bool-set-once-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _gone_ok(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _code_and_message(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """A Boolean attribute stored as false still exists, so a set-once UpdateItem guarded by
    attribute_not_exists is refused; on a new key it creates the item, and a repeat is refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-boolne-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "device", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "device", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    def enroll_once(key):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #e = :yes",
            ConditionExpression="attribute_not_exists(#e)",
            ExpressionAttributeNames={"#e": "enrolled"},
            ExpressionAttributeValues={":yes": {"BOOL": True}},
            ReturnValues="ALL_NEW",
        )

    opted_out = {"device": {"S": "sensor-off"}}
    ddb.put_item(TableName=table, Item={**opted_out, "enrolled": {"BOOL": False}})
    got = _code_and_message(lambda: enroll_once(opted_out))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on a stored false Boolean answered {got!r}"
    )
    still = ddb.get_item(TableName=table, Key=opted_out, ConsistentRead=True).get("Item")
    assert still == {**opted_out, "enrolled": {"BOOL": False}}, (
        f"after the refused set-once update the item read back as {still!r}"
    )

    fresh = {"device": {"S": "sensor-new"}}
    created = enroll_once(fresh)["Attributes"]
    assert created == {**fresh, "enrolled": {"BOOL": True}}, (
        f"set-once update on a new key returned {created!r}"
    )
    repeat = _code_and_message(lambda: enroll_once(fresh))
    assert repeat == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"repeating the set-once update on the key it created answered {repeat!r}"
    )
    stored = ddb.get_item(TableName=table, Key=fresh, ConsistentRead=True).get("Item")
    assert stored == {**fresh, "enrolled": {"BOOL": True}}, (
        f"the item the set-once update created read back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
