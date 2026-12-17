"""update-item-attribute-exists-holds-on-binary-set-in-map-and-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-holds-on-binary-set-in-map-and-list"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _guarded_delete(undo, *gone_codes: str):
    """Cleanup that calls ``undo``; it returns quietly only when AWS says the thing is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until_active(ddb, ctx, table: str) -> None:
    """Poll DescribeTable until the table is ACTIVE, inside the time the check has left."""
    limit = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"table {table!r} still {status!r} when the wait ran out")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists holds for a Binary Set held in a map and in a list element, so guarded
    UpdateItems apply; once the nested set's last member is deleted the same guard fails.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-abs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded_delete(lambda: ddb.delete_table(TableName=table),
                                   "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"pk": {"S": "keys-1"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "vault": {"M": {"key_set": {"BS": [b"\x0a"]}}},
        "rings": {"L": [{"S": "spare"}, {"BS": [b"\x01", b"\x02"]}]},
        "uses": {"N": "0"},
    })

    def use(condition: str, update: str = "SET uses = uses + :one", extra: dict | None = None):
        values = {":one": {"N": "1"}, **(extra or {})}
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression=update,
            ConditionExpression=condition,
            ExpressionAttributeValues=values,
            ReturnValues="UPDATED_NEW",
        )

    in_map = use("attribute_exists(vault.key_set)")
    assert in_map["Attributes"] == {"uses": {"N": "1"}}, (
        f"guard on the set in a map returned {in_map.get('Attributes')!r}"
    )
    in_list = use("attribute_exists(rings[1])")
    assert in_list["Attributes"] == {"uses": {"N": "2"}}, (
        f"guard on the set in a list element returned {in_list.get('Attributes')!r}"
    )

    emptied = use("attribute_exists(vault.key_set)",
                  "SET uses = uses + :one DELETE vault.key_set :gone", {":gone": {"BS": [b"\x0a"]}})
    assert emptied["Attributes"] == {"uses": {"N": "3"}}, (
        f"deleting the last member returned {emptied.get('Attributes')!r}"
    )
    got = _refusal(lambda: use("attribute_exists(vault.key_set)"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists on the emptied nested set answered {got!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["uses"] == {"N": "3"}, f"uses is {stored['uses']!r}; the refused write must not count"
    assert stored["vault"] == {"M": {}}, f"the map read back as {stored['vault']!r}, expected it empty"
    ring = stored["rings"]["L"]
    assert ring[0] == {"S": "spare"} and set(ring[1]["BS"]) == {b"\x01", b"\x02"}, (
        f"the list read back as {stored['rings']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
