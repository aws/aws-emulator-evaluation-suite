"""update-item-set-operand-through-number-set-index-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-operand-through-number-set-index-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_MISSING_OPERAND = "The provided expression refers to an attribute that does not exist in the item"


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


def _refusal(fn):
    """(code, message) of the refused call; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but succeeded: {answer!r}")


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
    """A SET operand that indexes into a number set, or dereferences a string, names no attribute:
    UpdateItem is refused and writes nothing, while the same copy out of a real list succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-nsopnd-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "gauge-7"}}
    stored = {
        **key,
        "readings": {"NS": ["11", "23", "35"]},
        "label": {"S": "north"},
        "history": {"L": [{"N": "11"}, {"S": "calibrated"}]},
    }
    ddb.put_item(TableName=table, Item=stored)

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET firstReading = readings[0]",
    ))
    assert got == ("ValidationException", _MISSING_OPERAND), (
        f"copying readings[0] out of a number set answered {got!r}"
    )

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET firstReading = #lb.#part",
        ExpressionAttributeNames={"#lb": "label", "#part": "prefix"},
    ))
    assert got == ("ValidationException", _MISSING_OPERAND), (
        f"copying label.prefix out of a string answered {got!r}"
    )

    after_refusals = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(after_refusals) == _canon(stored), (
        f"the refused updates changed the item; it now reads {after_refusals!r}"
    )

    copied = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET firstReading = history[0]",
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert copied == {"firstReading": {"N": "11"}}, (
        f"copying history[0] out of a list returned {copied!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(final) == _canon({**stored, "firstReading": {"N": "11"}}), (
        f"after the list copy the item reads {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
