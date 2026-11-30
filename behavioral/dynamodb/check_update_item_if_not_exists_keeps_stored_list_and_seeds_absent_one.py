"""update-item-if-not-exists-keeps-stored-list-and-seeds-absent-one."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-keeps-stored-list-and-seeds-absent-one"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]


def _guarded(undo, *gone_codes):
    """Cleanup that runs ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _stored(ddb, table, key):
    got = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True)
    assert "Item" in got, f"GetItem found no item under key {key!r}: {got!r}"
    return got["Item"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """SET with if_not_exists on a List attribute keeps a stored list as it was and evaluates to
    the fallback list only where the attribute or the whole item is absent, also inside list_append.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ine-list-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    stored_list = {"L": [{"S": "alpha"}, {"N": "1"}]}
    ddb.put_item(TableName=table, Item={"pk": {"S": "row-1"}, "history": stored_list})

    fallback = {"L": [{"S": "seed"}]}
    ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "row-1"}},
        UpdateExpression="SET history = if_not_exists(history, :fb), backlog = if_not_exists(backlog, :fb)",
        ExpressionAttributeValues={":fb": fallback},
    )
    item = _stored(ddb, table, "row-1")
    assert item.get("history") == stored_list, (
        f"if_not_exists must evaluate to the stored list {stored_list!r}, item became {item!r}"
    )
    assert item.get("backlog") == fallback, (
        f"if_not_exists on an absent attribute must store the fallback {fallback!r}, got {item!r}"
    )

    # The fallback's type is irrelevant once the path exists: the stored list is the result.
    ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "row-1"}},
        UpdateExpression="SET history = if_not_exists(history, :text)",
        ExpressionAttributeValues={":text": {"S": "not-a-list"}},
    )
    item = _stored(ddb, table, "row-1")
    assert item.get("history") == stored_list, (
        f"a String fallback must not replace the stored list {stored_list!r}, item became {item!r}"
    )

    ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "row-1"}},
        UpdateExpression=(
            "SET history = list_append(if_not_exists(history, :none), :more), "
            "fresh = list_append(if_not_exists(fresh, :none), :more)"
        ),
        ExpressionAttributeValues={":none": {"L": []}, ":more": {"L": [{"S": "beta"}]}},
    )
    item = _stored(ddb, table, "row-1")
    want_history = {"L": [{"S": "alpha"}, {"N": "1"}, {"S": "beta"}]}
    assert item.get("history") == want_history, (
        f"appending to if_not_exists of a stored list must give {want_history!r}, got {item!r}"
    )
    assert item.get("fresh") == {"L": [{"S": "beta"}]}, (
        f"appending to the empty fallback of an absent list must give one element, got {item!r}"
    )

    # On an item that does not exist yet the attribute is absent, so the fallback creates it.
    ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "row-2"}},
        UpdateExpression="SET history = if_not_exists(history, :fb)",
        ExpressionAttributeValues={":fb": fallback},
    )
    created = _stored(ddb, table, "row-2")
    assert created == {"pk": {"S": "row-2"}, "history": fallback}, (
        f"UpdateItem on an absent item must create it holding only the fallback list, got {created!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
