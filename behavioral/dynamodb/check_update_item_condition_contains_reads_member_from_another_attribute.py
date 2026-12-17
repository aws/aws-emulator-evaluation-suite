"""update-item-condition-contains-reads-member-from-another-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-reads-member-from-another-attribute"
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


def _delete_and_wait(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _failure(call):
    """The (code, message) ``call`` fails with; raises when the call is applied."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the guarded update went through: {resp!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """contains(set, path) looks up the member named by another attribute of the item: the grant
    applies while that String is in the String Set and fails its condition once it is not.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ctpath-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _delete_and_wait(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "member-5"}}
    ddb.put_item(TableName=table, Item={
        **key, "allowed": {"SS": ["gold", "silver"]}, "tier": {"S": "silver"}, "grants": {"N": "0"},
    })

    def grant():
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET #g = #g + :one",
            ConditionExpression="contains(#allowed, #tier)",
            ExpressionAttributeNames={"#g": "grants", "#allowed": "allowed", "#tier": "tier"},
            ExpressionAttributeValues={":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
        )

    granted = grant()
    assert granted["Attributes"] == {"grants": {"N": "1"}}, (
        f"contains(allowed, tier) with tier 'silver' returned {granted!r}"
    )

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #tier = :t",
        ExpressionAttributeNames={"#tier": "tier"},
        ExpressionAttributeValues={":t": {"S": "bronze"}},
    )
    got = _failure(grant)
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"contains(allowed, tier) with tier 'bronze' answered {got!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["grants"] == {"N": "1"} and item["tier"] == {"S": "bronze"}, (
        f"after the failed grant the item reads {item!r}"
    )
    assert sorted(item["allowed"]["SS"]) == ["gold", "silver"], (
        f"the allowed set changed to {item['allowed']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
