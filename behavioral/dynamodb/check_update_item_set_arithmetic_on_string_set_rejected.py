"""update-item-set-arithmetic-on-string-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-arithmetic-on-string-set-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal's code and message; an accepted call raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the update succeeded with {out!r}")


def _teardown_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """`SET s = s + :n` and `SET s = s - :n` on a stored String Set are refused for the operand's data
    type and change nothing, while the same `+` on a Number and `ADD` on the set both apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-arith-ss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "h", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "h", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=table: _teardown_table(ddb, n))
    allowance = max(30.0, min(240.0, _time_left(ctx) - 90.0))
    give_up = time.monotonic() + allowance
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > give_up:
            raise AssertionError(f"table was not ACTIVE within {allowance:.0f}s")
        time.sleep(2)

    key = {"h": {"S": "card"}}
    ddb.put_item(TableName=table, Item={
        **key, "badges": {"SS": ["early", "helper"]}, "visits": {"N": "4"},
    })

    for op in ("+", "-"):
        expression = f"SET badges = badges {op} :one"
        code, message = _code_and_message(lambda e=expression: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=e,
            ExpressionAttributeValues={":one": {"N": "1"}},
        ))
        assert (code, message) == ("ValidationException", _WRONG_TYPE), (
            f"{expression!r} on a String Set answered {code!r} {message!r}, "
            f"expected ValidationException {_WRONG_TYPE!r}"
        )

    after_refusals = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(after_refusals["badges"]["SS"]) == ["early", "helper"] \
        and after_refusals["visits"] == {"N": "4"} and set(after_refusals) == {"h", "badges", "visits"}, (
        f"the refused arithmetic changed the item to {after_refusals!r}"
    )

    # Legal neighbours: the identical `+` on a Number attribute, and ADD of a set to the set.
    counted = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET visits = visits + :one",
        ExpressionAttributeValues={":one": {"N": "1"}}, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert counted == {"visits": {"N": "5"}}, f"SET visits = visits + :one returned {counted!r}"

    grown = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="ADD badges :more",
        ExpressionAttributeValues={":more": {"SS": ["mentor"]}}, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert sorted(grown.get("badges", {}).get("SS", [])) == ["early", "helper", "mentor"], (
        f"ADD badges :more returned {grown!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert sorted(final["badges"]["SS"]) == ["early", "helper", "mentor"] \
        and final["visits"] == {"N": "5"}, f"a consistent read after the legal updates returned {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
