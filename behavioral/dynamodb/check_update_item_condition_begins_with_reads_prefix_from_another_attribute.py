"""update-item-condition-begins-with-reads-prefix-from-another-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-begins-with-reads-prefix-from-another-attribute"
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


def _drop(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(call):
    """(code, message) of the refusal ``call`` meets; an applied call raises instead."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to fail its condition, it returned {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """begins_with takes its prefix operand from another attribute of the same item: the write
    applies while the stored prefix matches and fails its condition once that attribute changes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwpath-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "part-42"}}
    ddb.put_item(TableName=table, Item={
        **key, "sku": {"S": "ab-1234"}, "family": {"S": "ab-"}, "rev": {"N": "0"},
    })

    def guarded(update: str, values: dict):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression=update,
            ConditionExpression="begins_with(#sku, #fam)",
            ExpressionAttributeNames={"#sku": "sku", "#fam": "family", "#rev": "rev"},
            ExpressionAttributeValues=values,
            ReturnValues="ALL_NEW",
        )

    # The prefix 'ab-' is read from the item itself, and the same write moves it to 'zz-'.
    first = guarded("SET #rev = #rev + :one, #fam = :next",
                    {":one": {"N": "1"}, ":next": {"S": "zz-"}})["Attributes"]
    assert first["rev"] == {"N": "1"} and first["family"] == {"S": "zz-"}, (
        f"begins_with(sku, family) with family 'ab-' did not apply the write: {first!r}"
    )

    got = _refused(lambda: guarded("SET #rev = #rev + :one", {":one": {"N": "1"}}))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with(sku, family) with family 'zz-' answered {got!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == {**key, "sku": {"S": "ab-1234"}, "family": {"S": "zz-"}, "rev": {"N": "1"}}, (
        f"after one applied and one failed update the item reads {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
