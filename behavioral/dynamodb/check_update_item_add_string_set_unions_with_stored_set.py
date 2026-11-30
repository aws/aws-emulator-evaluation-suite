"""update-item-add-string-set-unions-with-stored-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-add-string-set-unions-with-stored-set"
GROUP = "update-expression"
SERVICES = ["dynamodb"]


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _stored(ddb, table: str, key: dict) -> dict:
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ADD of a string set merges it into a stored string set as a union with no duplicates,
    and on an absent attribute it stores the operand set itself.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-ssadd-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"pk": {"S": "colours"}}
    ddb.put_item(TableName=table, Item={**key, "palette": {"SS": ["red", "teal"]}})

    answer = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="ADD palette :more, extras :seed",
        ExpressionAttributeValues={
            ":more": {"SS": ["teal", "amber", "plum"]},
            ":seed": {"SS": ["ochre"]},
        },
        ReturnValues="UPDATED_NEW",
    )
    returned = answer.get("Attributes", {})
    assert set(returned) == {"palette", "extras"}, (
        f"UPDATED_NEW should name exactly the two ADD targets, got {sorted(returned)!r}"
    )
    assert sorted(returned["palette"].get("SS", [])) == ["amber", "plum", "red", "teal"], (
        f"UPDATED_NEW palette was {returned['palette']!r}, expected the union of both sets"
    )

    item = _stored(ddb, table, key)
    palette = item.get("palette", {})
    assert list(palette) == ["SS"], f"palette is no longer a string set: {palette!r}"
    assert sorted(palette["SS"]) == ["amber", "plum", "red", "teal"], (
        f"stored palette {sorted(palette['SS'])!r}: expected each member once, the shared 'teal' "
        "not duplicated"
    )
    assert item.get("extras") == {"SS": ["ochre"]}, (
        f"ADD onto an absent attribute should store the operand set, got {item.get('extras')!r}"
    )

    # A repeated ADD of members already present leaves the set as it is.
    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="ADD palette :again",
        ExpressionAttributeValues={":again": {"SS": ["red", "plum"]}},
    )
    again = _stored(ddb, table, key).get("palette", {})
    assert sorted(again.get("SS", [])) == ["amber", "plum", "red", "teal"], (
        f"re-adding present members changed the set to {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
