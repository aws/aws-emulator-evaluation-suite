"""update-item-begins-with-on-stored-string-set-rejected-while-contains-member-applies."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-on-stored-string-set-rejected-while-contains-member-applies"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal_of(fn):
    """(code, message) of the refusal; when the update is applied the check fails here."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update should have failed its condition, it returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """begins_with on a String Set fails UpdateItem's condition even when every member starts
    with the prefix, while contains() of a whole member on the same set applies the update.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "lot", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "lot", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _retire_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"lot": {"S": "kiln-7"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "finishes": {"SS": ["amber-glass", "amber-tile"]}, "grade": {"S": "raw"}},
    )

    def regrade(condition: str, operand: str, grade: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET grade = :g",
            ConditionExpression=condition,
            ExpressionAttributeNames={"#f": "finishes"},
            ExpressionAttributeValues={":v": {"S": operand}, ":g": {"S": grade}},
            ReturnValues="UPDATED_NEW",
        )

    held = regrade("contains(#f, :v)", "amber-glass", "sorted")
    assert held["Attributes"] == {"grade": {"S": "sorted"}}, (
        f"contains of a whole String Set member did not apply: {held.get('Attributes')!r}"
    )

    got = _refusal_of(lambda: regrade("begins_with(#f, :v)", "amber", "glazed"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on the String Set answered {got!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["grade"] == {"S": "sorted"}, f"grade after the failed condition is {item['grade']!r}"
    finishes = sorted(item["finishes"]["SS"])
    assert finishes == ["amber-glass", "amber-tile"], f"the String Set now reads {finishes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
