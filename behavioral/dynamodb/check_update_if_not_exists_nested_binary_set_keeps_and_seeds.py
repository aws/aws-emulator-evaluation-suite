"""update-if-not-exists-nested-binary-set-keeps-and-seeds."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-if-not-exists-nested-binary-set-keeps-and-seeds"
GROUP = "update-expression-functions"
SERVICES = ["dynamodb"]


def _until_active(ddb, name, budget_s):
    """Read DescribeTable until the table is ACTIVE; raise when ``budget_s`` elapses first."""
    stop = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop(ddb, name, budget_s):
    """Delete the table and read until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name!r} still listed {budget_s:.0f}s after delete")
        time.sleep(2)


def _members(attr):
    """The members of a Binary Set attribute value as a set of bytes."""
    assert set(attr) == {"BS"}, f"expected a Binary Set value, got {attr!r}"
    return set(attr["BS"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """if_not_exists on a Binary Set held in a map member or a list element keeps the stored
    members, and seeds the default where that nested path is absent.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-inebs-")
    budget_s = max(30.0, (ctx.time_left() or 300.0) - 60.0)

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "dev", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "dev", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop(ddb, name, budget_s))
    _until_active(ddb, table, budget_s)

    key = {"dev": {"S": "badge-reader"}}
    kept_map = {b"\x11\x22", b"\x33"}
    kept_list = {b"\xaa", b"\xbb\xcc"}
    seed = {"BS": [b"\x01"]}
    ddb.put_item(TableName=table, Item={
        **key,
        "badge_keys": {"M": {"active_set": {"BS": sorted(kept_map)}}},
        "slot_list": {"L": [{"BS": sorted(kept_list)}]},
    })

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression=(
            "SET badge_keys.active_set = if_not_exists(badge_keys.active_set, :seed), "
            "badge_keys.spare_set = if_not_exists(badge_keys.spare_set, :seed), "
            "slot_list[0] = if_not_exists(slot_list[0], :seed), "
            "slot_list[1] = if_not_exists(slot_list[1], :seed)"
        ),
        ExpressionAttributeValues={":seed": seed},
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    keys = item["badge_keys"]["M"]
    slot_list = item["slot_list"]["L"]
    assert _members(keys["active_set"]) == kept_map, (
        f"badge_keys.active_set after if_not_exists is {keys['active_set']!r}, expected the stored members"
    )
    assert _members(keys["spare_set"]) == {b"\x01"}, (
        f"badge_keys.spare_set, absent before, is {keys['spare_set']!r}, expected the seeded default"
    )
    assert len(slot_list) == 2, f"slot_list after the update is {slot_list!r}, expected two elements"
    assert _members(slot_list[0]) == kept_list, (
        f"slot_list[0] after if_not_exists is {slot_list[0]!r}, expected the stored members"
    )
    assert _members(slot_list[1]) == {b"\x01"}, (
        f"slot_list[1], absent before, is {slot_list[1]!r}, expected the seeded default"
    )
    assert set(item) == {"dev", "badge_keys", "slot_list"}, f"item attributes are {sorted(item)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
