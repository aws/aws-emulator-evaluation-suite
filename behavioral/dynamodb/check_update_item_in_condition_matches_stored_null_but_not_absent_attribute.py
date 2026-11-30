"""update-item-in-condition-matches-stored-null-but-not-absent-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-in-condition-matches-stored-null-but-not-absent-attribute"
GROUP = "conditions"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _guarded(undo, *gone_codes):
    """Cleanup that runs ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IN holds for an attribute stored as NULL when the list carries a NULL value, and is false
    against a list without one and for an absent attribute, so those updates are refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-in-null-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "slot"}}
    ddb.put_item(TableName=table, Item={**key, "owner": {"NULL": True}, "tick": {"N": "0"}})

    def bump(condition, subject, values):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #tick = #tick + :one",
            ConditionExpression=condition,
            ExpressionAttributeNames={"#tick": "tick", "#subject": subject},
            ExpressionAttributeValues={":one": {"N": "1"}, **values},
        )

    bump("#subject IN (:name, :nothing)", "owner", {":name": {"S": "someone"}, ":nothing": {"NULL": True}})

    got = _refusal(lambda: bump("#subject IN (:name, :no)", "owner", {":name": {"S": "someone"}, ":no": {"BOOL": False}}))
    assert got == _FAILED, f"NULL IN (S, BOOL false) must fail the condition, got {got!r}"

    got = _refusal(lambda: bump("#subject IN (:name, :nothing)", "vacant", {":name": {"S": "someone"}, ":nothing": {"NULL": True}}))
    assert got == _FAILED, f"an absent attribute must not match a NULL in the IN list, got {got!r}"

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item == {**key, "owner": {"NULL": True}, "tick": {"N": "1"}}, (
        f"only the NULL-matching update may apply (tick 1, owner still NULL), item is {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
