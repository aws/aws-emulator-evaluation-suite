"""update-item-condition-size-as-in-operand-gates-write."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-size-as-in-operand-gates-write"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]

_CONDITION_FAILED = "The conditional request failed"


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
    raise AssertionError(f"the conditional update was expected to be refused but returned {out!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """size() of a String Set is a valid left operand of IN in an UpdateItem condition: the write
    lands while the member count is in the list and is refused once a new member moves it out.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-szin-")
    _make_table(ddb, table)
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, table)

    key = {"pk": {"S": "basket"}}
    ddb.put_item(TableName=table, Item={**key, "labels": {"SS": ["amber", "slate"]},
                                        "writes": {"N": "0"}})

    def gated_bump(*allowed: int):
        placeholders = ", ".join(f":c{i}" for i in range(len(allowed)))
        values = {f":c{i}": {"N": str(n)} for i, n in enumerate(allowed)}
        values[":inc"] = {"N": "1"}
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD writes :inc",
            ConditionExpression=f"size(labels) IN ({placeholders})",
            ExpressionAttributeValues=values, ReturnValues="UPDATED_NEW",
        )

    first = gated_bump(1, 2)
    assert first["Attributes"] == {"writes": {"N": "1"}}, (
        f"size(labels) IN (1, 2) with two members should apply the ADD; got {first!r}"
    )

    ddb.update_item(TableName=table, Key=key, UpdateExpression="ADD labels :more",
                    ExpressionAttributeValues={":more": {"SS": ["coral"]}})

    code, message = _refused(lambda: gated_bump(1, 2))
    assert (code, message) == ("ConditionalCheckFailedException", _CONDITION_FAILED), (
        f"size(labels) IN (1, 2) with three members answered {(code, message)!r}"
    )

    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert held["writes"] == {"N": "1"}, (
        f"the refused conditional ADD still changed writes to {held['writes']!r}"
    )

    # Legal neighbour: the same IN form whose list holds the new member count.
    third = gated_bump(2, 3)
    assert third["Attributes"] == {"writes": {"N": "2"}}, (
        f"size(labels) IN (2, 3) with three members should apply the ADD; got {third!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["writes"] == {"N": "2"} and sorted(final["labels"]["SS"]) == [
        "amber", "coral", "slate"
    ], f"after two applied ADDs and one refusal the item reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
