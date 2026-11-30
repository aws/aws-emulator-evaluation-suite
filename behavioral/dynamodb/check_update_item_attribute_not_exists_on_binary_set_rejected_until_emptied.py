"""update-item-attribute-not-exists-on-binary-set-rejected-until-emptied."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-binary-set-rejected-until-emptied"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _cleanup_table(ddb, table_name: str) -> None:
    """Delete the table and block until it is gone."""
    try:
        ddb.delete_table(TableName=table_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table_name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(call) -> ClientError:
    try:
        resp = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"a conditional update meant to be refused went through: {resp!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_not_exists on a held binary-set attribute is false and refuses UpdateItem; a DELETE
    of every element removes the attribute, after which the identical conditional update applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table_name = ctx.unique_name("sim2real-bsnotex-")
    ddb.create_table(
        TableName=table_name,
        AttributeDefinitions=[{"AttributeName": "upload", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "upload", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table_name: _cleanup_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table_name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"upload": {"S": "multipart-3"}}
    parts = [b"\x00\x10", b"\x20\x30\x40"]
    ddb.put_item(TableName=table_name, Item={**key, "pending": {"BS": parts}})

    def finalize():
        return ddb.update_item(
            TableName=table_name,
            Key=key,
            UpdateExpression="SET #done = :yes",
            ConditionExpression="attribute_not_exists(#p)",
            ExpressionAttributeNames={"#done": "complete", "#p": "pending"},
            ExpressionAttributeValues={":yes": {"S": "sealed"}},
        )

    exc = _refused(finalize)
    err = exc.response["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists(pending) with pending a present binary set answered {got!r}"
    )
    held = ddb.get_item(TableName=table_name, Key=key, ConsistentRead=True)["Item"]
    assert "complete" not in held, f"the refused update still wrote complete: {held!r}"
    assert sorted(held["pending"]["BS"]) == sorted(parts), f"pending changed to {held['pending']!r}"

    emptied = ddb.update_item(
        TableName=table_name,
        Key=key,
        UpdateExpression="DELETE #p :all",
        ExpressionAttributeNames={"#p": "pending"},
        ExpressionAttributeValues={":all": {"BS": parts}},
        ReturnValues="ALL_NEW",
    )["Attributes"]
    assert "pending" not in emptied, (
        f"deleting every element of the binary set left the attribute in place: {emptied!r}"
    )

    finalize()
    final = ddb.get_item(TableName=table_name, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "complete": {"S": "sealed"}}, (
        f"once pending was emptied the conditional update should apply; item is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
