"""update-item-in-condition-on-number-set-rejects-subset-superset-and-string-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-in-condition-on-number-set-rejects-subset-superset-and-string-set"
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
    """IN on a Number Set attribute compares whole set values: the same members in another order
    or spellings match, while a subset, a superset or a String Set of the same digits do not.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-in-ns-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "board"}}
    ddb.put_item(TableName=table, Item={**key, "picks": {"NS": ["4", "8", "15"]}, "hits": {"N": "0"}})

    def bump(values):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression="picks IN (:first, :second)",
            ExpressionAttributeValues={":one": {"N": "1"}, **values},
        )

    bump({":first": {"NS": ["4", "8"]}, ":second": {"NS": ["15", "4", "8"]}})
    # Set members compare as numbers, so other spellings of the same values still match.
    bump({":first": {"NS": ["4", "8"]}, ":second": {"NS": ["4.0", "08", "1.5E1"]}})

    got = _refusal(lambda: bump({":first": {"NS": ["4", "8"]}, ":second": {"NS": ["4", "8", "15", "16"]}}))
    assert got == _FAILED, f"a subset and a superset must not match the stored Number Set, got {got!r}"

    got = _refusal(lambda: bump({":first": {"SS": ["4", "8", "15"]}, ":second": {"N": "4"}}))
    assert got == _FAILED, f"a String Set and a Number must not equal a Number Set, got {got!r}"

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})
    assert item.get("hits") == {"N": "2"}, f"only the two matching updates may apply (hits 2), item is {item!r}"
    assert set(item.get("picks", {}).get("NS", [])) == {"4", "8", "15"}, (
        f"the stored Number Set must be untouched, item is {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
