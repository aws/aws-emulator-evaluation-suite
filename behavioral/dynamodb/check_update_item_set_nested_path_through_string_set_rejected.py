"""update-item-set-nested-path-through-string-set-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-nested-path-through-string-set-rejected"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]

_INVALID_PATH = "The document path provided in the update expression is invalid for update"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted, answering {answer!r}")


def _drop_table(ddb, name):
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
    """A SET whose path steps into a String Set as if it were a map is refused and the set is
    left as it was, while the same nested SET into a map attribute of the same item applies.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ss-nest-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"id": {"S": "colours"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "palette": {"SS": ["teal", "amber"]}, "detail": {"M": {}}},
    )

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET detail.shade = :v",
        ExpressionAttributeValues={":v": {"S": "dark"}},
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["detail"] == {"M": {"shade": {"S": "dark"}}}, (
        f"SET detail.shade into a map left detail as {item['detail']!r}"
    )

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET palette.shade = :v",
        ExpressionAttributeValues={":v": {"S": "light"}},
    ))
    assert got == ("ValidationException", _INVALID_PATH), (
        f"SET palette.shade with palette a String Set answered {got!r}, expected "
        f"{('ValidationException', _INVALID_PATH)!r}"
    )

    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert set(after["palette"]["SS"]) == {"teal", "amber"}, (
        f"the refused update changed palette to {after['palette']!r}"
    )
    assert after["detail"] == {"M": {"shade": {"S": "dark"}}}, (
        f"the refused update changed detail to {after['detail']!r}"
    )
    assert sorted(after) == ["detail", "id", "palette"], (
        f"the refused update left attributes {sorted(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
