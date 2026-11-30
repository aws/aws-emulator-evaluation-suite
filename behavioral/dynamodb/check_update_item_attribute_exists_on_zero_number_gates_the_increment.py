"""update-item-attribute-exists-on-zero-number-gates-the-increment."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-on-zero-number-gates-the-increment"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _gone_ok(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _code_and_message(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags(
    "axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """attribute_exists is true for a Number attribute holding zero, so a guarded ADD applies; the
    same guard on an absent attribute or a missing item refuses and writes nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-nexist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    counted = {"acct": {"S": "counter-a"}}
    ddb.put_item(TableName=table, Item={**counted, "hits": {"N": "0"}})

    def bump(key, attr):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD #c :one",
            ConditionExpression="attribute_exists(#c)",
            ExpressionAttributeNames={"#c": attr},
            ExpressionAttributeValues={":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
        )

    new = bump(counted, "hits")["Attributes"]
    assert new == {"hits": {"N": "1"}}, f"guarded ADD on a zero Number returned {new!r}"

    missing_attr = _code_and_message(lambda: bump(counted, "misses"))
    assert missing_attr == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists on an absent attribute answered {missing_attr!r}"
    )
    after = ddb.get_item(TableName=table, Key=counted, ConsistentRead=True).get("Item")
    assert after == {**counted, "hits": {"N": "1"}}, (
        f"the counter item read back as {after!r}; expected hits=1 and no misses attribute"
    )

    ghost = {"acct": {"S": "counter-never-written"}}
    missing_item = _code_and_message(lambda: bump(ghost, "hits"))
    assert missing_item == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists against a missing item answered {missing_item!r}"
    )
    absent = ddb.get_item(TableName=table, Key=ghost, ConsistentRead=True)
    assert "Item" not in absent, (
        f"a refused guarded ADD created an item: {absent.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
