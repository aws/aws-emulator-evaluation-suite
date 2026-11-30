"""update-item-attribute-not-exists-on-number-set-rejected-until-members-deleted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-number-set-rejected-until-members-deleted"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; a not-found code from the named set means nothing is left to delete."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _failed_with(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; raises when the update goes through instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the guarded update went through: {out!r}")


def _sorted_sets(item):
    if item is None:
        return None
    return {k: {t: sorted(v) if t.endswith("S") and t != "S" else v for t, v in av.items()}
            for k, av in item.items()}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_not_exists() on a stored Number Set fails an UpdateItem; once DELETE removes the
    set's last members the attribute is gone and the same guarded update applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-nsguard-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"sku": {"S": "widget-9"}}
    seeded = {**key, "sizes": {"NS": ["38", "41.5"]}}
    ddb.put_item(TableName=table, Item=seeded)

    def claim():
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET claimed = :yes",
            ConditionExpression="attribute_not_exists(sizes)",
            ExpressionAttributeValues={":yes": {"BOOL": True}},
        )

    def look() -> dict:
        return _sorted_sets(ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item"))

    got = _failed_with(claim)
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists on a present Number Set answered {got!r}"
    )
    unchanged = look()
    assert unchanged == _sorted_sets(seeded), f"the refused claim left the item as {unchanged!r}"

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="DELETE sizes :drop",
        ExpressionAttributeValues={":drop": {"NS": ["41.5", "38"]}},
    )
    emptied = look()
    assert emptied == key, (
        f"deleting every member should remove the set attribute, the item reads {emptied!r}"
    )

    claim()
    claimed = look()
    assert claimed == {**key, "claimed": {"BOOL": True}}, (
        f"attribute_not_exists held after the set was emptied, yet the item reads {claimed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
