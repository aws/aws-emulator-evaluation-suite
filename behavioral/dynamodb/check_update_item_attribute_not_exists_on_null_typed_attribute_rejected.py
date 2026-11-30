"""update-item-attribute-not-exists-on-null-typed-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-null-typed-attribute-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the table is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _condition_failure(fn) -> tuple[str, str, dict]:
    """The code, message and ALL_OLD item carried by the error ``fn`` raises; success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                exc.response.get("Item", {}))
    raise AssertionError(f"UpdateItem was expected to fail its condition but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An attribute stored as NULL exists, so attribute_not_exists() on it fails an UpdateItem and
    leaves the item intact, while the same guard on an absent name applies the write.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-nullguard-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"id": {"S": "profile-3"}}
    original = {**key, "nickname": {"NULL": True}, "visits": {"N": "5"}}
    ddb.put_item(TableName=table, Item=original)

    def guarded(name: str):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET visits = visits + :step",
            ConditionExpression="attribute_not_exists(#a)",
            ExpressionAttributeNames={"#a": name},
            ExpressionAttributeValues={":step": {"N": "1"}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
            ReturnValues="UPDATED_NEW",
        )

    def current() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")

    code, message, old = _condition_failure(lambda: guarded("nickname"))
    assert (code, message) == ("ConditionalCheckFailedException",
                               "The conditional request failed"), (
        f"attribute_not_exists on a NULL-typed attribute answered {code!r} / {message!r}"
    )
    assert old == original, f"the failed guard reported the old item as {old!r}"
    held = current()
    assert held == original, f"the failed guard still rewrote the item to {held!r}"

    applied = guarded("email")
    assert applied["Attributes"] == {"visits": {"N": "6"}}, (
        f"attribute_not_exists on an absent name returned {applied['Attributes']!r}"
    )
    final = current()
    assert final == {**original, "visits": {"N": "6"}}, (
        f"after the absent-name guard held, the item reads {final!r}"
    )
    assert final["nickname"] == {"NULL": True}, (
        f"the NULL-typed attribute changed to {final.get('nickname')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
