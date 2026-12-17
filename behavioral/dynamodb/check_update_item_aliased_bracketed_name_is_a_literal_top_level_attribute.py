"""update-item-aliased-bracketed-name-is-a-literal-top-level-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-aliased-bracketed-name-is-a-literal-top-level-attribute"
GROUP = "update-expression-paths"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An alias whose name holds brackets names one top-level attribute, so SET and REMOVE through
    it never touch the list element spelled the same way, and both may share one expression.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ExpressionAttributeNames.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-brname-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "rack", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "rack", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"rack": {"S": "r-7"}}
    ddb.put_item(TableName=table, Item={**key, "slots": {"L": [{"S": "disk"}, {"S": "fan"}]}})
    literal = {"#lit": "slots[0]"}

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    created = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #lit = :tag",
        ExpressionAttributeNames=literal, ExpressionAttributeValues={":tag": {"S": "label"}},
        ReturnValues="UPDATED_NEW",
    )
    assert created.get("Attributes") == {"slots[0]": {"S": "label"}}, (
        f"SET through an alias for 'slots[0]' returned {created.get('Attributes')!r}"
    )
    item = stored()
    assert item == {**key, "slots": {"L": [{"S": "disk"}, {"S": "fan"}]},
                    "slots[0]": {"S": "label"}}, (
        f"the aliased SET must add a top-level 'slots[0]' and leave the list alone: {item!r}"
    )

    # The literal attribute and the list element are different paths, so one SET may name both.
    both = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #lit = :next, slots[0] = :part",
        ExpressionAttributeNames=literal,
        ExpressionAttributeValues={":next": {"S": "relabel"}, ":part": {"S": "psu"}},
        ReturnValues="UPDATED_OLD",
    )
    assert both.get("Attributes") == {
        "slots[0]": {"S": "label"}, "slots": {"L": [{"S": "disk"}]},
    }, f"UPDATED_OLD for the literal name and the list element was {both.get('Attributes')!r}"
    item = stored()
    assert item.get("slots") == {"L": [{"S": "psu"}, {"S": "fan"}]}, (
        f"the unaliased slots[0] must replace the first list element: {item.get('slots')!r}"
    )
    assert item.get("slots[0]") == {"S": "relabel"}, (
        f"the aliased name must hold the new literal value: {item.get('slots[0]')!r}"
    )

    gone = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE #lit",
        ConditionExpression="attribute_exists(#lit)",
        ExpressionAttributeNames=literal, ReturnValues="ALL_NEW",
    )
    assert gone.get("Attributes") == {**key, "slots": {"L": [{"S": "psu"}, {"S": "fan"}]}}, (
        f"REMOVE through the alias must drop only the literal attribute: {gone.get('Attributes')!r}"
    )
    projected = ddb.get_item(
        TableName=table, Key=key, ConsistentRead=True,
        ProjectionExpression="#lit, slots[1]", ExpressionAttributeNames=literal,
    )["Item"]
    assert projected == {"slots": {"L": [{"S": "fan"}]}}, (
        f"projecting the removed literal and slots[1] returned {projected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
