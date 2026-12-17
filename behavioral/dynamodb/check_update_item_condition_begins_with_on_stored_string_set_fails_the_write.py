"""update-item-condition-begins-with-on-stored-string-set-fails-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-on-stored-string-set-fails-the-write"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_CONDITION_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal_of(call):
    """The (code, message) pair ``call`` is refused with; a call that returns fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional update was applied, returning {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with whose path is a stored String Set is false even when a member has the prefix,
    so the update fails its condition; the same prefix on a String attribute applies the write.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "crate-7"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "labels": {"SS": ["red-1", "blue"]},
        "headline": {"S": "red-1"},
        "bumps": {"N": "0"},
    })

    def bump_if_prefixed(attr: str):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET #b = #b + :one",
            ConditionExpression="begins_with(#a, :pre)",
            ExpressionAttributeNames={"#b": "bumps", "#a": attr},
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": {"S": "red"}},
            ReturnValues="UPDATED_NEW",
        )

    def stored_bumps():
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        return item["bumps"]

    got = _refusal_of(lambda: bump_if_prefixed("labels"))
    assert got == _CONDITION_FAILED, (
        f"begins_with on a String Set holding 'red-1' with prefix 'red' answered {got!r}, "
        f"expected {_CONDITION_FAILED!r}"
    )
    assert stored_bumps() == {"N": "0"}, (
        f"the refused update still changed bumps to {stored_bumps()!r}"
    )

    applied = bump_if_prefixed("headline")
    assert applied["Attributes"] == {"bumps": {"N": "1"}}, (
        f"begins_with on the String 'red-1' with prefix 'red' returned {applied!r}"
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(item["labels"]["SS"]) == ["blue", "red-1"] and item["bumps"] == {"N": "1"}, (
        f"after one refused and one applied update the item reads {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
