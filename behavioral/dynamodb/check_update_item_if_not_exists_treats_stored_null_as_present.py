"""update-item-if-not-exists-treats-stored-null-as-present."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-treats-stored-null-as-present"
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


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An attribute holding the NULL type exists, so if_not_exists yields it, at the top level and
    inside a map, while the same expression writes the fallback where the path is absent.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ine-null-")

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

    holder = {"pk": {"S": "nulls"}}
    empty = {"pk": {"S": "bare"}}
    ddb.put_item(
        TableName=table,
        Item={**holder, "handled_by": {"NULL": True}, "prefs": {"M": {"tz": {"NULL": True}}}},
    )
    ddb.put_item(TableName=table, Item={**empty, "prefs": {"M": {}}})

    expr = (
        "SET handled_by = if_not_exists(handled_by, :who), "
        "prefs.tz = if_not_exists(prefs.tz, :zone)"
    )
    values = {":who": {"S": "ops-team"}, ":zone": {"S": "UTC"}}

    kept = ddb.update_item(
        TableName=table, Key=holder, UpdateExpression=expr,
        ExpressionAttributeValues=values, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert kept == {"handled_by": {"NULL": True}, "prefs": {"M": {"tz": {"NULL": True}}}}, (
        f"if_not_exists over stored NULL values returned {kept!r}, expected both NULLs kept"
    )

    # The legal neighbour: both paths absent, so each fallback is written.
    filled = ddb.update_item(
        TableName=table, Key=empty, UpdateExpression=expr,
        ExpressionAttributeValues=values, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert filled == {"handled_by": {"S": "ops-team"}, "prefs": {"M": {"tz": {"S": "UTC"}}}}, (
        f"if_not_exists over absent paths returned {filled!r}, expected both fallbacks"
    )

    # A condition sees the stored NULL as an existing attribute too.
    present = ddb.update_item(
        TableName=table, Key=holder,
        UpdateExpression="SET seen = :yes",
        ConditionExpression="attribute_exists(handled_by) AND attribute_type(handled_by, :null)",
        ExpressionAttributeValues={":yes": {"BOOL": True}, ":null": {"S": "NULL"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert present == {"seen": {"BOOL": True}}, (
        f"a condition requiring a NULL-typed handled_by returned {present!r}"
    )

    stored = ddb.get_item(TableName=table, Key=holder, ConsistentRead=True)["Item"]
    assert stored == {
        **holder,
        "handled_by": {"NULL": True},
        "prefs": {"M": {"tz": {"NULL": True}}},
        "seen": {"BOOL": True},
    }, f"the item holding NULLs now reads {stored!r}"
    bare = ddb.get_item(TableName=table, Key=empty, ConsistentRead=True)["Item"]
    assert bare == {**empty, "handled_by": {"S": "ops-team"}, "prefs": {"M": {"tz": {"S": "UTC"}}}}, (
        f"the item without the attributes now reads {bare!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
