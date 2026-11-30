"""update-if-not-exists-binary-set-path-keeps-members."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-if-not-exists-binary-set-path-keeps-members"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_HELD = [b"\x01\x02\x03", b"\x80"]
_DEFAULT = [b"\x09"]


def _table_teardown(ddb, table_name: str):
    def drop() -> None:
        try:
            ddb.delete_table(TableName=table_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise

    return drop


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """if_not_exists on a Binary Set path keeps the stored members whatever the default's type,
    and an absent path takes the Binary Set default, which later ADDs merge into.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table_name = ctx.unique_name("sim2real-ine-bs-")
    ddb.create_table(
        TableName=table_name,
        AttributeDefinitions=[{"AttributeName": "owner", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "owner", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_table_teardown(ddb, table_name))
    ddb.get_waiter("table_exists").wait(
        TableName=table_name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    key = {"owner": {"S": "device-3"}}
    ddb.put_item(TableName=table_name, Item={**key, "digests": {"BS": _HELD}})

    ddb.update_item(
        TableName=table_name,
        Key=key,
        UpdateExpression=(
            "SET digests = if_not_exists(digests, :bin), "
            "mirror = if_not_exists(digests, :txt), "
            "spare = if_not_exists(spare, :bin)"
        ),
        ExpressionAttributeValues={":bin": {"BS": _DEFAULT}, ":txt": {"SS": ["text"]}},
    )
    item = ddb.get_item(TableName=table_name, Key=key, ConsistentRead=True)["Item"]
    for attr in ("digests", "mirror"):
        assert set(item[attr]) == {"BS"}, f"{attr} is typed {sorted(item[attr])!r}, not BS"
        assert sorted(item[attr]["BS"]) == sorted(_HELD), (
            f"{attr} holds {sorted(item[attr]['BS'])!r}; the stored members were {sorted(_HELD)!r}"
        )
    assert item.get("spare") == {"BS": _DEFAULT}, (
        f"the absent path was not seeded with the Binary Set default: {item.get('spare')!r}"
    )

    # The seeded default is a real Binary Set: an ADD merges into it.
    ddb.update_item(
        TableName=table_name,
        Key=key,
        UpdateExpression="ADD spare :extra",
        ExpressionAttributeValues={":extra": {"BS": [b"\x0a"]}},
    )
    spare = ddb.get_item(TableName=table_name, Key=key, ConsistentRead=True)["Item"]["spare"]
    assert set(spare) == {"BS"} and sorted(spare["BS"]) == [b"\x09", b"\x0a"], (
        f"ADD into the seeded set produced {spare!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
