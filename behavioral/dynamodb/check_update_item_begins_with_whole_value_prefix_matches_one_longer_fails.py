"""update-item-begins-with-whole-value-prefix-matches-one-longer-fails."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-whole-value-prefix-matches-one-longer-fails"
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


def _refused(fn):
    """The (code, message) a refused call carries; a call that goes through raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with is true when the prefix is the whole String value and false for that value plus
    one more character, so only the first update applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwfull-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "part-77"}}
    sku = "KX-204"
    ddb.put_item(TableName=table, Item={**key, "sku": {"S": sku}, "hold": {"N": "0"}})

    def hold_if(prefix: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #h = #h + :one",
            ConditionExpression="begins_with(#s, :pre)",
            ExpressionAttributeNames={"#h": "hold", "#s": "sku"},
            ExpressionAttributeValues={":one": {"N": "1"}, ":pre": {"S": prefix}},
            ReturnValues="UPDATED_NEW",
        )

    def hold() -> str:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]["hold"]["N"]

    applied = hold_if(sku)
    assert applied.get("Attributes") == {"hold": {"N": "1"}}, (
        f"begins_with(sku, {sku!r}) with the whole value returned {applied.get('Attributes')!r}"
    )
    assert hold() == "1", f"after the whole-value prefix hold reads {hold()!r}, expected '1'"

    longer = sku + "0"
    got = _refused(lambda: hold_if(longer))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with(sku, {longer!r}), one character past the value, answered {got!r}"
    )
    assert hold() == "1", f"the refused update moved hold to {hold()!r}, expected '1'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
