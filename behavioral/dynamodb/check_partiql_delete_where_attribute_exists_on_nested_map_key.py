"""partiql-delete-where-attribute-exists-on-nested-map-key."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-delete-where-attribute-exists-on-nested-map-key"
GROUP = "partiql-write-conditions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _refused(fn) -> dict:
    """The error response ``fn`` raises; an applied statement fails the check, quoting it."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the statement applied although its WHERE should be false: {out!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL DELETE whose WHERE tests attribute_exists on a key inside a map attribute
    removes the item when the key is present, and fails the write condition when it is absent.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.delete.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqlmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    def settings(owner: str) -> dict:
        return {"pk": {"S": owner}, "opts": {"M": {"units": {"S": "metric"}, "zoom": {"N": "3"}}}}

    for owner in ("member-a", "member-b"):
        ddb.put_item(TableName=table, Item=settings(owner))

    def drop_if(owner: str, inner: str, **extra):
        return ddb.execute_statement(
            Statement=f'DELETE FROM "{table}" WHERE "pk" = ? AND attribute_exists("opts"."{inner}")',
            Parameters=[{"S": owner}],
            **extra,
        )

    drop_if("member-a", "units")
    gone = ddb.get_item(TableName=table, Key={"pk": {"S": "member-a"}}, ConsistentRead=True)
    assert "Item" not in gone, (
        f"DELETE guarded by a present map key left the item {gone.get('Item')!r}"
    )

    refused = _refused(
        lambda: drop_if("member-b", "locale", ReturnValuesOnConditionCheckFailure="ALL_OLD")
    )
    err = refused["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists on an absent map key answered {got!r}"
    )
    assert refused.get("Item") == settings("member-b"), (
        f"the failed condition reported old item {refused.get('Item')!r}, "
        f"expected {settings('member-b')!r}"
    )

    kept = ddb.get_item(TableName=table, Key={"pk": {"S": "member-b"}}, ConsistentRead=True)
    assert kept.get("Item") == settings("member-b"), (
        f"after the refused DELETE the item reads {kept.get('Item')!r}, "
        f"expected {settings('member-b')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
