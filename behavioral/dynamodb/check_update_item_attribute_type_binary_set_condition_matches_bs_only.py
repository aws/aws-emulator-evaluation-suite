"""update-item-attribute-type-binary-set-condition-matches-bs-only."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-binary-set-condition-matches-bs-only"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _drop_table(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(call):
    """The ClientError ``call`` raises; a success is itself a failed assertion."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"UpdateItem was expected to fail its condition but returned {outcome!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type(path, 'BS') holds for a binary-set attribute, so the guarded update applies,
    while the neighbouring type names 'SS' and 'B' evaluate false and leave the item unchanged.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bstype-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"doc": {"S": "blob-holder"}}
    digests = [b"\x0a\x0b", b"\xff\x00\x01"]
    ddb.put_item(
        TableName=table,
        Item={**key, "digests": {"BS": digests}, "hits": {"N": "0"}},
    )

    applied = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET #h = #h + :inc",
        ConditionExpression="attribute_type(#d, :want)",
        ExpressionAttributeNames={"#h": "hits", "#d": "digests"},
        ExpressionAttributeValues={":inc": {"N": "1"}, ":want": {"S": "BS"}},
        ReturnValues="UPDATED_NEW",
    )
    assert applied.get("Attributes") == {"hits": {"N": "1"}}, (
        f"update guarded by attribute_type(digests, 'BS') returned {applied.get('Attributes')!r}, "
        "expected hits raised to 1"
    )

    for wrong in ("SS", "B"):
        exc = _refusal(
            lambda w=wrong: ddb.update_item(
                TableName=table,
                Key=key,
                UpdateExpression="SET #h = #h + :inc",
                ConditionExpression="attribute_type(#d, :want)",
                ExpressionAttributeNames={"#h": "hits", "#d": "digests"},
                ExpressionAttributeValues={":inc": {"N": "1"}, ":want": {"S": w}},
                ReturnValuesOnConditionCheckFailure="ALL_OLD",
            )
        )
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
        assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
            f"attribute_type(digests, {wrong!r}) on a binary set answered {got!r}"
        )
        old = exc.response.get("Item")
        assert old is not None and old.get("hits") == {"N": "1"}, (
            f"the refused update with type {wrong!r} returned old item {old!r}, expected hits 1"
        )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert stored is not None, "the item vanished after the conditional updates"
    assert stored.get("hits") == {"N": "1"}, (
        f"hits is {stored.get('hits')!r} after one matching and two mismatched conditions, expected 1"
    )
    assert sorted(stored["digests"]["BS"]) == sorted(digests), (
        f"digests changed to {stored['digests']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
