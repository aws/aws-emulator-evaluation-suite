"""update-item-if-not-exists-keeps-stored-false-boolean."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-keeps-stored-false-boolean"
GROUP = "update-expression-functions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, reserve: float = 20.0, floor: float = 30.0) -> float:
    """Seconds a wait may take: what the runner leaves, less a reserve, never below the floor."""
    left = ctx.time_left()
    if left is None:
        return 240.0
    return max(floor, left - reserve)


def _drop_table(ctx, ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    attempts = max(5, int(_wait_s(ctx, reserve=5.0, floor=10.0) // 2))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _stored(ddb, table: str, pk: str) -> dict:
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True)["Item"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """SET a = if_not_exists(a, :d) on a stored BOOL false keeps false, even when :d is another
    type, while the same expression on an item without the attribute writes the default.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ine-bool-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: _drop_table(ctx, ddb, table), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(_wait_s(ctx) // 2))}
    )

    ddb.put_item(
        TableName=table,
        Item={"pk": {"S": "has-flag"}, "enabled": {"BOOL": False}, "note": {"S": "kept"}},
    )
    ddb.put_item(TableName=table, Item={"pk": {"S": "no-flag"}, "note": {"S": "kept"}})

    expr = "SET enabled = if_not_exists(enabled, :fallback)"

    # A stored false is a present attribute: the function yields the stored value.
    kept = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "has-flag"}},
        UpdateExpression=expr,
        ExpressionAttributeValues={":fallback": {"BOOL": True}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert kept == {"enabled": {"BOOL": False}}, (
        f"if_not_exists over a stored BOOL false returned {kept!r}, expected the stored false"
    )

    # A fallback of a different type does not coerce or replace the stored BOOL.
    kept_typed = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "has-flag"}},
        UpdateExpression=expr,
        ExpressionAttributeValues={":fallback": {"N": "1"}},
        ReturnValues="ALL_NEW",
    )["Attributes"]
    assert kept_typed["enabled"] == {"BOOL": False}, (
        f"a Number fallback changed the stored BOOL to {kept_typed['enabled']!r}"
    )

    # The legal neighbour: the attribute is absent, so the fallback is written.
    added = ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "no-flag"}},
        UpdateExpression=expr,
        ExpressionAttributeValues={":fallback": {"BOOL": True}},
        ReturnValues="UPDATED_OLD",
    )
    assert "Attributes" not in added, (
        f"UPDATED_OLD for a newly written attribute returned {added.get('Attributes')!r}"
    )

    with_flag = _stored(ddb, table, "has-flag")
    assert with_flag == {
        "pk": {"S": "has-flag"}, "enabled": {"BOOL": False}, "note": {"S": "kept"}
    }, f"item with a stored false now reads {with_flag!r}"
    without_flag = _stored(ddb, table, "no-flag")
    assert without_flag == {
        "pk": {"S": "no-flag"}, "enabled": {"BOOL": True}, "note": {"S": "kept"}
    }, f"item without the attribute now reads {without_flag!r}, expected the fallback true"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
