"""update-item-condition-contains-on-bool-attribute-fails-the-condition."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-bool-attribute-fails-the-condition"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = "The conditional request failed"


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _make_table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-has-bool-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    ctx.on_cleanup(drop)
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """contains() over a stored Boolean is accepted but never true, for a Boolean or a String
    operand, so the update fails its condition and writes nothing; NOT contains() over it, and
    contains() of true over a List holding true, both apply.
    """
    ddb = ctx.client("dynamodb")
    table = _make_table(ctx, ddb)
    key = {"pk": {"S": "gate"}}
    original = {**key, "open": {"BOOL": True}, "history": {"L": [{"BOOL": True}, {"S": "shut"}]}}
    ddb.put_item(TableName=table, Item=original)

    for operand in ({"BOOL": True}, {"S": "true"}):
        exc = _refusal(lambda op=operand: ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET marker = :m",
            ConditionExpression="contains(#o, :probe)",
            ExpressionAttributeNames={"#o": "open"},
            ExpressionAttributeValues={":m": {"S": "written"}, ":probe": op},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        ))
        err = exc.response["Error"]
        got = (err["Code"], err["Message"])
        assert got == ("ConditionalCheckFailedException", _FAILED), (
            f"contains over a Boolean with operand {operand!r} must fail the condition; got {got!r}"
        )
        assert exc.response.get("Item") == original, (
            f"the failed condition must return the stored item; got {exc.response.get('Item')!r}"
        )
        now = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        assert now == original, f"a failed condition wrote to the item: {now!r}"

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET negated = :m",
        ConditionExpression="NOT contains(#o, :probe)",
        ExpressionAttributeNames={"#o": "open"},
        ExpressionAttributeValues={":m": {"S": "written"}, ":probe": {"BOOL": True}},
    )
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET listed = :m",
        ConditionExpression="contains(history, :probe)",
        ExpressionAttributeValues={":m": {"S": "written"}, ":probe": {"BOOL": True}},
    )
    now = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert now == {**original, "negated": {"S": "written"}, "listed": {"S": "written"}}, (
        f"NOT contains over the Boolean and contains over the List must both apply: {now!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
