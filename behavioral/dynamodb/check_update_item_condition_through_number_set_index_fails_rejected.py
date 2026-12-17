"""update-item-condition-through-number-set-index-fails-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-through-number-set-index-fails-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = "The conditional request failed"


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """(code, message, returned item) of the refused call; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response.get("Item")
    raise AssertionError(f"the conditional update was expected to fail but succeeded: {answer!r}")


def _canon(item):
    """The item with each set's members sorted, since a set carries no order."""
    if item is None:
        return None
    return {
        name: {kind: sorted(members) if kind in ("SS", "NS", "BS") else members
               for kind, members in value.items()}
        for name, value in item.items()
    }


def _until_active(ddb, ctx, table):
    """Read the table's status every 2 s until it is ACTIVE."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE; last status {status!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A condition reaching into a number set by index finds no attribute there: exists, equality
    and size tests fail the update with the item unchanged; attribute_not_exists holds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-nscond-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "batch-41"}}
    stored = {**key, "sizes": {"NS": ["4", "9", "16"]}, "state": {"S": "open"}}
    ddb.put_item(TableName=table, Item=stored)

    def guarded(condition, values, mark):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET #st = :mark",
            ConditionExpression=condition,
            ExpressionAttributeNames={"#st": "state"},
            ExpressionAttributeValues={":mark": {"S": mark}, **values},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    for condition, values in (
        ("attribute_exists(sizes[0])", {}),
        ("sizes[0] = :four", {":four": {"N": "4"}}),
        ("size(sizes[0]) = :one", {":one": {"N": "1"}}),
    ):
        code, message, old = _refused(lambda c=condition, v=values: guarded(c, v, "closed"))
        assert (code, message) == ("ConditionalCheckFailedException", _FAILED), (
            f"the condition {condition!r} answered {(code, message)!r}"
        )
        assert _canon(old) == _canon(stored), f"the failed {condition!r} returned the old item {old!r}"

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(unchanged) == _canon(stored), f"the failed conditions changed the item to {unchanged!r}"

    guarded("attribute_not_exists(sizes[0])", {}, "indexed-absent")
    after_absent = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(after_absent) == _canon({**stored, "state": {"S": "indexed-absent"}}), (
        f"attribute_not_exists(sizes[0]) did not let the update through: {after_absent!r}"
    )

    guarded("size(sizes) = :three", {":three": {"N": "3"}}, "counted")
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(final) == _canon({**stored, "state": {"S": "counted"}}), (
        f"size(sizes) = 3 over the whole set did not let the update through: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
