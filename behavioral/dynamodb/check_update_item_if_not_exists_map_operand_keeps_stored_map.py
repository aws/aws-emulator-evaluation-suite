"""update-item-if-not-exists-map-operand-keeps-stored-map."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-map-operand-keeps-stored-map"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_STORED = {"M": {"member_tier": {"S": "gold"}, "joined_year": {"N": "2019"}}}
_DEFAULT = {"M": {"member_tier": {"S": "basic"}, "opt_flags": {"L": [{"BOOL": True}]}}}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _remove_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _active_table(ctx, ddb) -> str:
    name = ctx.unique_name("sim2real-ine-map-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _remove_table(ddb, n))
    limit = max(30.0, min(240.0, _time_left(ctx) - 90.0))
    stop = time.monotonic() + limit
    while ddb.describe_table(TableName=name)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > stop:
            raise AssertionError(f"table not ACTIVE within {limit:.0f}s")
        time.sleep(2)
    return name


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`SET m = if_not_exists(m, :map)` leaves a stored Map whole rather than merging the default in,
    writes the default where `m` is absent, and works on a nested key under an existing Map.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = _active_table(ctx, ddb)
    key = {"id": {"S": "member"}}

    ddb.put_item(TableName=table, Item={**key, "user_profile": _STORED})

    kept = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET user_profile = if_not_exists(user_profile, :dflt)",
        ExpressionAttributeValues={":dflt": _DEFAULT},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert kept == {"user_profile": _STORED}, (
        f"if_not_exists on a present Map returned {kept!r}, expected the stored map unchanged"
    )

    nested_new = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET user_profile.home_area = if_not_exists(user_profile.home_area, :r)",
        ExpressionAttributeValues={":r": {"S": "west"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert nested_new == {"user_profile": {"M": {"home_area": {"S": "west"}}}}, (
        f"if_not_exists on an absent key of a present Map returned {nested_new!r}"
    )

    nested_kept = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET user_profile.member_tier = if_not_exists(user_profile.member_tier, :t)",
        ExpressionAttributeValues={":t": {"S": "basic"}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert nested_kept == {"user_profile": {"M": {"member_tier": {"S": "gold"}}}}, (
        f"if_not_exists on a present key of a Map returned {nested_kept!r}, expected member_tier gold"
    )

    filled = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET user_settings = if_not_exists(user_settings, :dflt)",
        ExpressionAttributeValues={":dflt": _DEFAULT},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert filled == {"user_settings": _DEFAULT}, (
        f"if_not_exists on an absent attribute returned {filled!r}, expected the default map"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    expected_profile = {"M": {**_STORED["M"], "home_area": {"S": "west"}}}
    assert item == {**key, "user_profile": expected_profile, "user_settings": _DEFAULT}, (
        f"a consistent read after the updates returned {item!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
