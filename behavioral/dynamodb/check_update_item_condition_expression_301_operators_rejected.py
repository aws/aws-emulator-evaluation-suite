"""update-item-condition-expression-301-operators-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-expression-301-operators-rejected"
GROUP = "expression-limits"
SERVICES = ["dynamodb"]

_OVER_CAP = (
    "ValidationException",
    "1 validation error detected: Invalid ConditionExpression: "
    "The expression contains too many operators; operator count: 301",
)


def _refusal(call) -> tuple:
    """Return the (code, message) pair ``call`` is refused with; raise if it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _equalities(count: int) -> str:
    """``count`` comparisons of the flag joined by AND: ``2 * count - 1`` operators."""
    return " AND ".join("flag = :on" for _ in range(count))


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem condition of 301 operators is refused naming the count and writes nothing,
    NOT and <> each counting as one, while a true condition of exactly 300 operators applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-opcap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    deadline = time.monotonic() + 120
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        assert time.monotonic() < deadline, "the table did not become ACTIVE within 120 s"
        time.sleep(2)

    key = {"pk": {"S": "ledger"}}
    ddb.put_item(TableName=table, Item={**key, "flag": {"S": "on"}, "qty": {"N": "0"}})
    values = {":on": {"S": "on"}, ":one": {"N": "1"}}

    # 151 comparisons and 150 ANDs: one operator past the cap.
    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET qty = qty + :one",
        ConditionExpression=_equalities(151), ExpressionAttributeValues=values,
    ))
    assert got == _OVER_CAP, f"a 301-operator condition answered {got!r}, expected {_OVER_CAP!r}"
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["qty"] == {"N": "0"}, f"the refused update changed qty to {stored['qty']!r}"

    # Two NOTs and two <> (4) + 2 ANDs + 148 comparisons + 147 ANDs = 301: past the cap only
    # when every NOT and every <> is counted; without them it would be 297.
    negated = "NOT flag <> :on AND NOT flag <> :on AND " + _equalities(148)
    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET qty = qty + :one",
        ConditionExpression=negated, ExpressionAttributeValues=values,
    ))
    assert got == _OVER_CAP, (
        f"the 301-operator negated condition answered {got!r}, expected {_OVER_CAP!r}"
    )
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["qty"] == {"N": "0"}, f"the negated refusal changed qty to {stored['qty']!r}"

    # NOT and <> (2) + 149 comparisons + 149 ANDs = 300 operators, and the condition holds.
    at_cap = "NOT flag <> :on AND " + _equalities(149)
    applied = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET qty = qty + :one",
        ConditionExpression=at_cap, ExpressionAttributeValues=values, ReturnValues="UPDATED_NEW",
    )
    assert applied["Attributes"] == {"qty": {"N": "1"}}, (
        f"the 300-operator condition returned {applied.get('Attributes')!r}, expected qty 1"
    )
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored == {**key, "flag": {"S": "on"}, "qty": {"N": "1"}}, (
        f"after the at-cap update the item read back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
