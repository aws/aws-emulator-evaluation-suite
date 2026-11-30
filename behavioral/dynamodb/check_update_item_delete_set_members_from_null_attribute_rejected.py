"""update-item-delete-set-members-from-null-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-delete-set-members-from-null-attribute-rejected"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _expect_refusal(call):
    """``call``'s ClientError as (code, message); raises AssertionError on success."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"DELETE succeeded where a refusal was expected: {resp!r}")


def _teardown_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DELETE of String Set members from an attribute holding NULL is refused as a type error
    and the NULL stays, while the same DELETE operand against a String Set removes its member.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-null-del-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "owner", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "owner", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _teardown_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"owner": {"S": "kim"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "badges": {"NULL": True}, "rolenames": {"SS": ["admin", "viewer"]}},
    )
    operand = {":gone": {"SS": ["admin"]}}

    got = _expect_refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE badges :gone",
        ExpressionAttributeValues=operand,
    ))
    assert got == ("ValidationException", _WRONG_TYPE), (
        f"DELETE badges :gone with badges NULL answered {got!r}, expected "
        f"{('ValidationException', _WRONG_TYPE)!r}"
    )
    same = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert same["badges"] == {"NULL": True}, f"the refused DELETE left badges {same['badges']!r}"
    assert set(same["rolenames"]["SS"]) == {"admin", "viewer"}, (
        f"the refused DELETE changed rolenames to {same['rolenames']!r}"
    )

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE rolenames :gone",
        ExpressionAttributeValues=operand,
    )
    trimmed = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert trimmed["rolenames"] == {"SS": ["viewer"]}, (
        f"DELETE rolenames :gone on a String Set left {trimmed['rolenames']!r}"
    )
    assert trimmed["badges"] == {"NULL": True}, f"badges became {trimmed['badges']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
