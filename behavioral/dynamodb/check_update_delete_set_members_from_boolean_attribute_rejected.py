"""update-delete-set-members-from-boolean-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-delete-set-members-from-boolean-attribute-rejected"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]
BOOL_OPERAND_MESSAGE = "An operand in the update expression has an incorrect data type"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was applied: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DELETE in an update expression subtracts members only from a set: aimed at a BOOL attribute it
    is a ValidationException that applies no action of the expression, while DELETE on a String Set works.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-delbool-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _await_active(ddb, ctx, table)

    key = {"id": {"S": "flags"}}
    original = {
        **key,
        "enabled": {"BOOL": True},
        "colors": {"SS": ["red", "green", "blue"]},
        "note": {"S": "before"},
    }
    ddb.put_item(TableName=table, Item=original)

    # The refused expression also carries a SET and a legal DELETE: none of them may land.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET note = :after DELETE enabled :drop, colors :drop",
        ExpressionAttributeValues={":after": {"S": "after"}, ":drop": {"SS": ["red"]}},
    ))
    assert (code, message) == ("ValidationException", BOOL_OPERAND_MESSAGE), (
        f"DELETE on a BOOL attribute answered {(code, message)!r}"
    )
    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    # A set's member order is not part of its value, so compare the String Set as a set.
    as_read = {**unchanged, "colors": sorted(unchanged["colors"]["SS"])}
    as_written = {**original, "colors": sorted(original["colors"]["SS"])}
    assert as_read == as_written, (
        f"the refused update must leave the item exactly as written, got {unchanged!r}"
    )

    # Legal neighbour: the same DELETE aimed only at the String Set is applied.
    out = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET note = :after DELETE colors :drop",
        ExpressionAttributeValues={":after": {"S": "after"}, ":drop": {"SS": ["red"]}},
        ReturnValues="ALL_NEW",
    )
    assert sorted(out["Attributes"]["colors"]["SS"]) == ["blue", "green"], (
        f"DELETE of 'red' from the String Set returned {out['Attributes'].get('colors')!r}"
    )
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(after["colors"]["SS"]) == ["blue", "green"], f"stored colors are {after['colors']!r}"
    assert after["note"] == {"S": "after"}, f"the SET beside the legal DELETE gave note {after['note']!r}"
    assert after["enabled"] == {"BOOL": True}, f"the BOOL attribute changed to {after['enabled']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
