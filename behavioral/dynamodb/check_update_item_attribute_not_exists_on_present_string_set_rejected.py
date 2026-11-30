"""update-item-attribute-not-exists-on-present-string-set-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-present-string-set-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]


def _delete_and_wait(ddb, tname: str) -> None:
    try:
        ddb.delete_table(TableName=tname)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=tname, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _expect_error(call) -> ClientError:
    """The error ``call`` raises; a call that succeeds fails the check with its response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected a refused conditional update, got {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_not_exists on a string-set attribute the item holds is false, so UpdateItem is
    refused unapplied; on an absent name it is true, and once the set is removed the same call applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    tname = ctx.unique_name("sim2real-ssnotex-")
    ddb.create_table(
        TableName=tname,
        AttributeDefinitions=[{"AttributeName": "user", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "user", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=tname: _delete_and_wait(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=tname, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"user": {"S": "member-42"}}
    ddb.put_item(TableName=tname, Item={**key, "roles": {"SS": ["reader", "editor"]}})

    def guarded(attr: str, flag: str):
        return ddb.update_item(
            TableName=tname,
            Key=key,
            UpdateExpression="SET #flag = :on",
            ConditionExpression="attribute_not_exists(#probe)",
            ExpressionAttributeNames={"#flag": flag, "#probe": attr},
            ExpressionAttributeValues={":on": {"BOOL": True}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    exc = _expect_error(lambda: guarded("roles", "onboarded"))
    err = exc.response["Error"]
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_not_exists(roles) with roles a present string set answered {got!r}"
    )
    old = exc.response.get("Item")
    assert old is not None and set(old["roles"]["SS"]) == {"reader", "editor"}, (
        f"the refused update returned old item {old!r}, expected roles {{reader, editor}}"
    )
    after = ddb.get_item(TableName=tname, Key=key, ConsistentRead=True)["Item"]
    assert "onboarded" not in after, f"the refused update still wrote onboarded: {after!r}"

    guarded("groups", "invited")
    after = ddb.get_item(TableName=tname, Key=key, ConsistentRead=True)["Item"]
    assert after.get("invited") == {"BOOL": True}, (
        f"attribute_not_exists on the absent name 'groups' did not let the update apply: {after!r}"
    )

    ddb.update_item(
        TableName=tname, Key=key, UpdateExpression="REMOVE #r", ExpressionAttributeNames={"#r": "roles"}
    )
    guarded("roles", "onboarded")
    final = ddb.get_item(TableName=tname, Key=key, ConsistentRead=True)["Item"]
    assert final.get("onboarded") == {"BOOL": True} and "roles" not in final, (
        f"after REMOVE roles the same conditional update should apply; item is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
