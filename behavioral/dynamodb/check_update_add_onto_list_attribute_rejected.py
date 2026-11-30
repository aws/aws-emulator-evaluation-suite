"""update-add-onto-list-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-add-onto-list-attribute-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _drop_table(ddb, table: str):
    def undo() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """ADD whose path holds a List is refused and the whole expression, its valid Number clause
    included, leaves the item untouched; without the List clause the same ADD applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-addlist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    key = {"id": {"S": "basket-7"}}
    ddb.put_item(
        TableName=table,
        Item={
            **key,
            "labels": {"L": [{"S": "red"}, {"N": "4"}]},
            "visits": {"N": "10"},
        },
    )

    def current() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    before = current()

    got = _refusal(
        lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD visits :step, labels :step",
            ExpressionAttributeValues={":step": {"N": "1"}},
        )
    )
    assert got == (
        "ValidationException",
        "An operand in the update expression has an incorrect data type",
    ), f"ADD onto a List attribute answered {got!r}"

    after_refusal = current()
    assert after_refusal == before, (
        f"a refused update changed the item from {before!r} to {after_refusal!r}"
    )

    # The legal neighbour: the same ADD without the List clause, then a list append via SET.
    ok = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD visits :step SET labels = list_append(labels, :tail)",
        ExpressionAttributeValues={":step": {"N": "1"}, ":tail": {"L": [{"S": "blue"}]}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert ok.get("visits") == {"N": "11"}, f"ADD on the Number returned {ok.get('visits')!r}"

    final = current()
    assert final["visits"] == {"N": "11"}, f"visits read back as {final['visits']!r}, not 11"
    assert final["labels"] == {"L": [{"S": "red"}, {"N": "4"}, {"S": "blue"}]}, (
        f"labels read back as {final['labels']!r}; expected the two originals then 'blue'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
