"""update-add-number-set-onto-stored-number-set-unions-by-numeric-value."""
from __future__ import annotations

import time
from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-add-number-set-onto-stored-number-set-unions-by-numeric-value"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_active(ddb, ctx, table: str) -> None:
    """Poll DescribeTable until the table is ACTIVE, within the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 45.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table!r} still {status!r} when the wait ran out")
        time.sleep(2)


def _numbers(attr: dict) -> list[Decimal]:
    return sorted(Decimal(v) for v in attr["NS"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ADD of a Number Set onto a stored Number Set yields the union compared by numeric value,
    so 2.0 merges with a stored 2 and 1E1 with a stored 10; sibling attributes stay as they were.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-nsadd-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _await_active(ddb, ctx, table)

    key = {"id": {"S": "scores"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "levels": {"NS": ["2", "10", "-3.5"]}, "label": {"S": "untouched"}},
    )

    out = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD levels :more",
        ExpressionAttributeValues={":more": {"NS": ["2.0", "1E1", "7", "0.25"]}},
        ReturnValues="UPDATED_NEW",
    )
    returned = out["Attributes"]
    assert set(returned) == {"levels"}, (
        f"UPDATED_NEW after ADD on one attribute should return only that attribute, got {sorted(returned)!r}"
    )
    want = [Decimal("-3.5"), Decimal("0.25"), Decimal("2"), Decimal("7"), Decimal("10")]
    assert _numbers(returned["levels"]) == want, (
        f"UPDATED_NEW levels {returned['levels']!r} is not the numeric union {want!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _numbers(stored["levels"]) == want, (
        f"stored levels {stored['levels']!r} is not the numeric union {want!r}"
    )
    assert len(stored["levels"]["NS"]) == 5, (
        f"2.0 and 1E1 equal stored members, so the set must hold 5 numbers, got {stored['levels']!r}"
    )
    assert stored["label"] == {"S": "untouched"}, f"sibling attribute changed: {stored['label']!r}"

    # The union is a set: the attribute's type stays NS and size() counts its distinct members.
    ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET label = :seen",
        ConditionExpression="attribute_type(levels, :ns) AND size(levels) = :five",
        ExpressionAttributeValues={
            ":seen": {"S": "five-members"},
            ":ns": {"S": "NS"},
            ":five": {"N": "5"},
        },
    )
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after["label"] == {"S": "five-members"}, (
        f"the condition on the unioned set's type and size did not hold; label is {after['label']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
