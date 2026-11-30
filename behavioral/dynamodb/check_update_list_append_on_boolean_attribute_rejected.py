"""update-list-append-on-boolean-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-list-append-on-boolean-attribute-rejected"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_WRONG_OPERAND = "An operand in the update expression has an incorrect data type"


def _wait_budget(ctx) -> float:
    """Seconds a table wait may take: under the runner's budget, never below a floor."""
    left = ctx.time_left()
    if left is None:
        return 120.0
    return max(10.0, min(120.0, left - 30.0))


def _refusal(call):
    """(code, message) of the refused call; a call that goes through fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name: str, budget_s: float) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(budget_s / 2))}
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """list_append over a stored Boolean attribute is refused and the Boolean keeps its value,
    while list_append over a stored List in the same item appends.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-lappbool-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t, _wait_budget(ctx)))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 1, "MaxAttempts": int(_wait_budget(ctx))}
    )

    key = {"pk": {"S": "switch"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "enabled": {"BOOL": True},
        "flips": {"L": [{"S": "on"}]},
    })
    tail = {":tail": {"L": [{"S": "off"}]}}

    # Legal neighbour: the identical expression over a List attribute appends.
    grown = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET flips = list_append(flips, :tail)",
        ExpressionAttributeValues=tail, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    want_flips = {"L": [{"S": "on"}, {"S": "off"}]}
    assert grown == {"flips": want_flips}, (
        f"list_append(flips, :tail) returned {grown!r}, expected flips={want_flips!r}"
    )

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET enabled = list_append(enabled, :tail)",
        ExpressionAttributeValues=tail,
    ))
    assert (code, message) == ("ValidationException", _WRONG_OPERAND), (
        f"list_append(enabled, :tail) with enabled stored as BOOL answered {(code, message)!r}, "
        f"expected {('ValidationException', _WRONG_OPERAND)!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["enabled"] == {"BOOL": True}, (
        f"the Boolean reads back as {item['enabled']!r} after the refused update, expected True"
    )
    assert item["flips"] == want_flips, (
        f"the List reads back as {item['flips']!r}, expected {want_flips!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
