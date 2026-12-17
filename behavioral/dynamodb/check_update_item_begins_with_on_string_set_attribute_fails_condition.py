"""update-item-begins-with-on-string-set-attribute-fails-condition."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-on-string-set-attribute-fails-condition"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _refusal(fn):
    """(code, message, returned item) of a refused call; a call that goes through raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], exc.response.get("Item")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with is false on a stored String Set even when every member has the prefix, so the
    update is refused and the item kept, while the same prefix on a String attribute applies it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "batch-12"}}
    original = {
        **key,
        "lots": {"SS": ["lot-a", "lot-b"]},
        "lead": {"S": "lot-a"},
        "checks": {"N": "0"},
    }
    ddb.put_item(TableName=table, Item=original)

    def mark(path: str, **extra):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD #k :one",
            ConditionExpression="begins_with(#p, :pre)",
            ExpressionAttributeNames={"#k": "checks", "#p": path},
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": {"S": "lot-"}},
            ReturnValues="UPDATED_NEW",
            **extra,
        )

    code, message, old = _refusal(lambda: mark("lots", ReturnValuesOnConditionCheckFailure="ALL_OLD"))
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on a String Set attribute answered {(code, message)!r}"
    )
    assert old is not None and old["checks"] == {"N": "0"}, f"the refusal carried the old item {old!r}"
    assert sorted(old["lots"]["SS"]) == ["lot-a", "lot-b"], f"the refusal's old set was {old['lots']!r}"

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["checks"] == {"N": "0"}, f"the refused update moved checks to {stored['checks']!r}"

    applied = mark("lead")
    assert applied.get("Attributes") == {"checks": {"N": "1"}}, (
        f"begins_with(lead, 'lot-') on a String returned {applied.get('Attributes')!r}"
    )
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["checks"] == {"N": "1"}, f"after the accepted update checks reads {stored['checks']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
