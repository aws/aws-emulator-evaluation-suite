"""update-list-append-number-set-as-second-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-list-append-number-set-as-second-operand-rejected"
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
    """list_append refuses a Number Set stored attribute in its second operand position, writing
    nothing to the target, while the same call with a List attribute there prepends as documented.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-lappns-")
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

    key = {"pk": {"S": "basket"}}
    stored = {
        **key,
        "scores": {"NS": ["4", "9"]},
        "trail": {"L": [{"N": "4"}, {"N": "9"}]},
    }
    ddb.put_item(TableName=table, Item=stored)
    head = {":head": {"L": [{"N": "1"}]}}

    # Legal neighbour: the List attribute in the same operand position prepends the literal.
    joined = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET joined = list_append(:head, trail)",
        ExpressionAttributeValues=head, ReturnValues="UPDATED_NEW",
    )["Attributes"]
    want_joined = {"L": [{"N": "1"}, {"N": "4"}, {"N": "9"}]}
    assert joined == {"joined": want_joined}, (
        f"list_append(:head, trail) returned {joined!r}, expected joined={want_joined!r}"
    )

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET merged = list_append(:head, scores)",
        ExpressionAttributeValues=head,
    ))
    assert (code, message) == ("ValidationException", _WRONG_OPERAND), (
        f"list_append(:head, scores) with scores stored as NS answered {(code, message)!r}, "
        f"expected {('ValidationException', _WRONG_OPERAND)!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert "merged" not in item, f"the refused update still wrote merged={item.get('merged')!r}"
    assert sorted(item["scores"]["NS"]) == ["4", "9"], (
        f"the Number Set changed to {item['scores']!r} after the refused update"
    )
    assert item["trail"] == stored["trail"] and item["joined"] == want_joined, (
        f"the list attributes read back as trail={item['trail']!r} joined={item.get('joined')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
