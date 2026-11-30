"""update-item-condition-between-list-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-between-list-operand-rejected"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_BETWEEN_LIST = (
    "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for "
    "operator or function; operator or function: BETWEEN, operand type: L"
)
_UNMET = "The conditional request failed"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_table(ddb, name, budget_s):
    """Delete the table and poll until DescribeTable answers not-found."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table still present {budget_s:.0f}s after DeleteTable")
        time.sleep(2)


def _await_active(ddb, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table status {status!r} after {budget_s:.0f}s, expected ACTIVE")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem condition using BETWEEN with a List bound is refused before evaluation, while
    numeric bounds over a stored List simply fail the condition and over a Number apply the update.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-btwl-")
    wait_s = max(30.0, (ctx.time_left() or 300.0) - 60.0)

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name, wait_s))
    _await_active(ddb, table, wait_s)

    key = {"pk": {"S": "reading"}}
    original = {
        **key,
        "lvl": {"N": "7"},
        "samples": {"L": [{"N": "3"}, {"N": "8"}]},
        "mark": {"S": "start"},
    }
    ddb.put_item(TableName=table, Item=original)

    def update(condition, values):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET mark = :m",
            ConditionExpression=condition,
            ExpressionAttributeValues={":m": {"S": "moved"}, **values},
        )

    list_lo = {"L": [{"N": "1"}]}
    list_hi = {"L": [{"N": "9"}]}
    for label, values in (
        ("both bounds L", {":lo": list_lo, ":hi": list_hi}),
        ("lower bound L", {":lo": list_lo, ":hi": {"N": "9"}}),
        ("upper bound L", {":lo": {"N": "1"}, ":hi": list_hi}),
    ):
        got = _refusal(lambda v=values: update("lvl BETWEEN :lo AND :hi", v))
        assert got == ("ValidationException", _BETWEEN_LIST), (
            f"'lvl BETWEEN :lo AND :hi' with {label} answered {got!r}, expected "
            f"('ValidationException', {_BETWEEN_LIST!r})"
        )

    # A stored List attribute is not refused: it is not orderable, so BETWEEN is simply false.
    got = _refusal(lambda: update("samples BETWEEN :lo AND :hi", {":lo": {"N": "1"}, ":hi": {"N": "9"}}))
    assert got == ("ConditionalCheckFailedException", _UNMET), (
        f"'samples BETWEEN :lo AND :hi' with samples stored as L answered {got!r}, expected "
        f"('ConditionalCheckFailedException', {_UNMET!r})"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item == original, f"item after the refused conditional updates is {item!r}, expected {original!r}"

    # Legal neighbour: Number bounds around a stored Number apply the update.
    resp = update("lvl BETWEEN :lo AND :hi", {":lo": {"N": "1"}, ":hi": {"N": "9"}})
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200, f"numeric BETWEEN update answered {resp!r}"
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**original, "mark": {"S": "moved"}}, (
        f"item after 'lvl BETWEEN 1 AND 9' with lvl=7 is {final!r}, expected mark='moved'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
