"""update-item-condition-contains-null-operand-matches-null-list-element."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-null-operand-matches-null-list-element"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _cleanup_call(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises too."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the conditional update was applied: {answer!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains(list, :v) with a NULL operand holds for a List holding a NULL element, so the
    UpdateItem applies; it fails on a List without one and on an attribute stored as NULL.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-cnull-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ref", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ref", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup_call(lambda: ddb.delete_table(TableName=table),
                                 "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"ref": {"S": "survey-4"}}
    stored = {
        **key,
        "answers": {"L": [{"S": "yes"}, {"NULL": True}, {"N": "3"}]},
        "complete": {"L": [{"S": "yes"}, {"N": "3"}]},
        "skipped": {"NULL": True},
        "marks": {"SS": ["init"]},
    }
    ddb.put_item(TableName=table, Item=stored)

    def mark(path: str, operand: dict, label: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD #m :label",
            ConditionExpression="contains(#p, :v)",
            ExpressionAttributeNames={"#m": "marks", "#p": path},
            ExpressionAttributeValues={":label": {"SS": [label]}, ":v": operand},
        )

    null = {"NULL": True}
    got = _refused(lambda: mark("complete", null, "complete-null"))
    assert got == _FAILED, f"contains(complete, NULL) on a List with no NULL element answered {got!r}"
    got = _refused(lambda: mark("skipped", {"S": "yes"}, "skipped-string"))
    assert got == _FAILED, f"contains(skipped, 'yes') on an attribute stored as NULL answered {got!r}"
    got = _refused(lambda: mark("skipped", null, "skipped-null"))
    assert got == _FAILED, f"contains(skipped, NULL) on an attribute stored as NULL answered {got!r}"

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == stored, f"three refused updates left the item as {unchanged!r}"

    mark("answers", null, "answers-null")
    mark("answers", {"N": "3"}, "answers-number")

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want = {"init", "answers-null", "answers-number"}
    assert set(final["marks"]["SS"]) == want, (
        f"marks is {sorted(final['marks']['SS'])!r}, expected {sorted(want)!r}"
    )
    assert final == {**stored, "marks": final["marks"]}, (
        f"the guarded updates changed attributes other than marks: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
