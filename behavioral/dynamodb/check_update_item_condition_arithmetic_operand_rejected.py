"""update-item-condition-arithmetic-operand-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-arithmetic-operand-rejected"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _make_table(ddb, name: str) -> None:
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _await_active(ddb, name: str, budget_s: float = 120.0) -> None:
    """Poll DescribeTable until the table reports ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name} still {status!r} after {budget_s}s")
        time.sleep(2)


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A condition expression has no arithmetic: '+' or '-' beside size() or a path is a syntax
    error naming the token, the item stays unchanged, and the bare comparison is accepted.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-condarith-")
    _make_table(ddb, table)
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, table)

    key = {"pk": {"S": "ledger"}}
    stored = {**key, "line_items": {"L": [{"S": "fee"}, {"S": "tax"}]}, "amount_n": {"N": "5"}}
    ddb.put_item(TableName=table, Item=stored)

    def bump(condition: str):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD hits :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}, ":two": {"N": "2"}},
        )

    cases = [
        ("size(line_items) + :one > :two", "+", ") + :one"),
        ("amount_n - :one > :two", "-", "amount_n - :one"),
    ]
    for condition, token, near in cases:
        code, message = _refused(lambda c=condition: bump(c))
        expected = (
            "1 validation error detected: Invalid ConditionExpression: Syntax error; "
            f'token: "{token}", near: "{near}"'
        )
        assert (code, message) == ("ValidationException", expected), (
            f"condition {condition!r} answered {(code, message)!r}"
        )

    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert held == stored, f"a refused arithmetic condition still changed the item to {held!r}"

    # Legal neighbour: the same comparisons without the arithmetic term.
    for condition in ("size(line_items) >= :two", "amount_n > :two"):
        bump(condition)
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**stored, "hits": {"N": "2"}}, (
        f"both comparisons without arithmetic should apply the ADD; the item reads {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
