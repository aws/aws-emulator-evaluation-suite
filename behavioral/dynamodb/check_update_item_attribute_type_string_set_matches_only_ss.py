"""update-item-attribute-type-string-set-matches-only-ss."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-string-set-matches-only-ss"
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


def _delete_and_wait(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _rejection(fn):
    """The (code, message) a conditional write is refused with; raises if it was applied."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the write should have failed its condition but returned {reply!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type(path, "SS") is true for a String Set, so a conditional ADD grows the set;
    "S" (its element type) and "NS" are false on the same attribute and leave the set as it was.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-atss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _delete_and_wait(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"sku": {"S": "lamp-02"}}
    ddb.put_item(TableName=table, Item={**key, "finishes": {"SS": ["brass", "matte"]}})

    def add_finish(type_token: str, finish: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD #f :new",
            ConditionExpression="attribute_type(#f, :t)",
            ExpressionAttributeNames={"#f": "finishes"},
            ExpressionAttributeValues={":t": {"S": type_token}, ":new": {"SS": [finish]}},
            ReturnValues="UPDATED_NEW",
        )

    grown = add_finish("SS", "chrome")
    got = sorted(grown["Attributes"]["finishes"]["SS"])
    assert got == ["brass", "chrome", "matte"], f"attribute_type SS did not let ADD grow the set: {got!r}"

    for token in ("S", "NS"):
        refused = _rejection(lambda tok=token: add_finish(tok, "copper"))
        assert refused == ("ConditionalCheckFailedException", "The conditional request failed"), (
            f"attribute_type {token} on a String Set gave {refused!r}"
        )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert list(item["finishes"]) == ["SS"], f"the attribute changed type: {item['finishes']!r}"
    assert sorted(item["finishes"]["SS"]) == ["brass", "chrome", "matte"], (
        f"a refused ADD changed the set: {sorted(item['finishes']['SS'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
