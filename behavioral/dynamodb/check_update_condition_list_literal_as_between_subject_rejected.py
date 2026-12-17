"""update-condition-list-literal-as-between-subject-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-list-literal-as-between-subject-rejected"
GROUP = "condition-expression-operands"
SERVICES = ["dynamodb"]

LIST_OPERAND = (
    "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for operator or function; "
    "operator or function: BETWEEN, operand type: L"
)


def _refused(call):
    """The (code, message) pair ``call`` is refused with; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateItem was expected to be refused but returned {answer!r}")


def _until_active(ddb, name, budget_s):
    """Read DescribeTable until the table is ACTIVE; raise when ``budget_s`` elapses first."""
    stop = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"table still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop(ddb, name, budget_s):
    """Delete the table and read until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"table {name!r} still listed {budget_s:.0f}s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A List value as the tested operand of BETWEEN, between two stored Number attributes, is
    refused before evaluation and changes nothing; a Number value there applies the update.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-btwsub-")
    budget_s = max(30.0, (ctx.time_left() or 300.0) - 60.0)

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "zone", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "zone", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop(ddb, name, budget_s))
    _until_active(ddb, table, budget_s)

    key = {"zone": {"S": "greenhouse"}}
    stored = {**key, "low_mark": {"N": "15"}, "high_mark": {"N": "30"}, "state": {"S": "idle"}}
    ddb.put_item(TableName=table, Item=stored)

    def guarded(probe):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET #s = :run",
            ConditionExpression=":probe BETWEEN low_mark AND high_mark",
            ExpressionAttributeNames={"#s": "state"},
            ExpressionAttributeValues={":run": {"S": "running"}, ":probe": probe},
        )

    got = _refused(lambda: guarded({"L": [{"N": "20"}]}))
    assert got == ("ValidationException", LIST_OPERAND), (
        f"':probe BETWEEN low_mark AND high_mark' with :probe a List answered {got!r}, expected "
        f"('ValidationException', {LIST_OPERAND!r})"
    )
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item == stored, f"item after the refused update is {item!r}, expected {stored!r}"

    # Legal neighbour: a Number in the same position is compared against the stored bounds.
    guarded({"N": "20"})
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**stored, "state": {"S": "running"}}, (
        f"item after the Number BETWEEN update is {final!r}, expected state='running'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
