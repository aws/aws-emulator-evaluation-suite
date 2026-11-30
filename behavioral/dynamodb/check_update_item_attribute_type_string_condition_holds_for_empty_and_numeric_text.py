"""update-item-attribute-type-string-condition-holds-for-empty-and-numeric-text."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-string-condition-holds-for-empty-and-numeric-text"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _table_gone(ddb, table: str) -> None:
    """Delete the table, then wait for it to disappear; only not-found counts as already gone."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _must_fail(call) -> ClientError:
    try:
        reply = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the update should have failed its condition but answered {reply!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type(path, 'S') is true for an empty string and for digit-only text alike, so the
    guarded update applies; 'N' and 'SS' are false for that text and the item stays as it was.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-stype-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _table_gone(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"acct": {"S": "ledger-1"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "memo": {"S": ""}, "code": {"S": "4096"}, "state": {"S": "open"}},
    )
    names = {"#m": "memo", "#c": "code", "#st": "state"}

    ok = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET #st = :next",
        ConditionExpression="attribute_type(#m, :str) AND attribute_type(#c, :str)",
        ExpressionAttributeNames=names,
        ExpressionAttributeValues={":next": {"S": "checked"}, ":str": {"S": "S"}},
        ReturnValues="UPDATED_NEW",
    )
    assert ok.get("Attributes") == {"state": {"S": "checked"}}, (
        f"update guarded by attribute_type 'S' on an empty and a digit-only string returned "
        f"{ok.get('Attributes')!r}, expected state set to 'checked'"
    )

    for path, wrong in (("#c", "N"), ("#m", "SS")):
        exc = _must_fail(
            lambda p=path, w=wrong: ddb.update_item(
                TableName=table,
                Key=key,
                UpdateExpression="SET #st = :next",
                ConditionExpression=f"attribute_type({p}, :bad)",
                ExpressionAttributeNames={"#st": names["#st"], p: names[p]},
                ExpressionAttributeValues={":next": {"S": "reopened"}, ":bad": {"S": w}},
            )
        )
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
        assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
            f"attribute_type({names[path]}, {wrong!r}) on a string attribute answered {got!r}"
        )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item is not None, "the ledger item is missing"
    assert item.get("state") == {"S": "checked"}, (
        f"state is {item.get('state')!r}; the mismatched type conditions must not have applied"
    )
    assert item.get("memo") == {"S": ""} and item.get("code") == {"S": "4096"}, (
        f"memo/code changed to {item.get('memo')!r}/{item.get('code')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
