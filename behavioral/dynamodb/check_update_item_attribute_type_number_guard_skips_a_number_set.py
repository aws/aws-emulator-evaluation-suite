"""update-item-attribute-type-number-guard-skips-a-number-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-number-guard-skips-a-number-set"
GROUP = "conditions"
SERVICES = ["dynamodb"]

_CCF = "ConditionalCheckFailedException"
_CCF_MESSAGE = "The conditional request failed"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_active(ddb, ctx, table: str) -> None:
    """Read DescribeTable until the new table reports ACTIVE, within the check's time."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE; last status {status!r}")


def _condition_failure(fn, what: str) -> None:
    """Assert ``fn`` fails its condition with the exact code and message."""
    try:
        out = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (_CCF, _CCF_MESSAGE), f"{what} gave {got!r}, expected {(_CCF, _CCF_MESSAGE)!r}"
        return
    raise AssertionError(f"{what} was applied, but its condition is false: {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_type with type N holds for a scalar number, so a guarded increment applies, and is
    false for a number set of the same name; type NS holds for the set and is false for the scalar.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-numtype-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    scalar_key = {"id": {"S": "stock-scalar"}}
    set_key = {"id": {"S": "stock-set"}}
    ddb.put_item(TableName=table, Item={**scalar_key, "qty": {"N": "-2.5"}})
    ddb.put_item(TableName=table, Item={**set_key, "qty": {"NS": ["4", "9"]}})

    def bump(key: dict, type_name: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #q = #q + :d",
            ConditionExpression="attribute_type(#q, :t)",
            ExpressionAttributeNames={"#q": "qty"},
            ExpressionAttributeValues={":t": {"S": type_name}, ":d": {"N": "10"}},
            ReturnValues="UPDATED_NEW",
        )

    out = bump(scalar_key, "N")
    assert out.get("Attributes") == {"qty": {"N": "7.5"}}, (
        f"an increment guarded by attribute_type N returned {out.get('Attributes')!r}, "
        "expected qty 7.5"
    )

    _condition_failure(lambda: bump(set_key, "N"), "attribute_type N on a number set")

    labelled = ddb.update_item(
        TableName=table,
        Key=set_key,
        UpdateExpression="SET #label = :l",
        ConditionExpression="attribute_type(#q, :t)",
        ExpressionAttributeNames={"#q": "qty", "#label": "label"},
        ExpressionAttributeValues={":t": {"S": "NS"}, ":l": {"S": "bin-seven"}},
        ReturnValues="UPDATED_NEW",
    )
    assert labelled.get("Attributes") == {"label": {"S": "bin-seven"}}, (
        f"a label write guarded by attribute_type NS on a number set returned "
        f"{labelled.get('Attributes')!r}, expected label bin-seven"
    )

    _condition_failure(lambda: bump(scalar_key, "NS"), "attribute_type NS on a scalar number")

    scalar = ddb.get_item(TableName=table, Key=scalar_key, ConsistentRead=True)["Item"]
    assert scalar.get("qty") == {"N": "7.5"}, (
        f"the scalar item reads qty {scalar.get('qty')!r}, expected only the one increment (7.5)"
    )
    stored_set = ddb.get_item(TableName=table, Key=set_key, ConsistentRead=True)["Item"]
    qty = stored_set.get("qty", {})
    assert set(qty) == {"NS"} and sorted(qty["NS"]) == ["4", "9"], (
        f"the number-set item reads qty {qty!r}, expected the untouched set {{4, 9}}"
    )
    assert stored_set.get("label") == {"S": "bin-seven"}, (
        f"the number-set item reads label {stored_set.get('label')!r}, expected bin-seven from the "
        "write guarded by attribute_type NS"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
