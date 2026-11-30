"""update-item-list-append-on-stored-number-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-list-append-on-stored-number-rejected"
GROUP = "update-expression-functions"
SERVICES = ["dynamodb"]

_BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, reserve: float = 20.0, floor: float = 30.0) -> float:
    """Seconds a wait may take: what the runner leaves, less a reserve, never below the floor."""
    left = ctx.time_left()
    if left is None:
        return 240.0
    return max(floor, left - reserve)


def _drop_table(ctx, ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    attempts = max(5, int(_wait_s(ctx, reserve=5.0, floor=10.0) // 2))
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but succeeded: {answer!r}")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """list_append whose path operand holds a stored Number is refused and nothing in the item
    changes, while the same append onto the item's stored List succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-lapp-num-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: _drop_table(ctx, ddb, table), "ResourceNotFoundException")
    )
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(_wait_s(ctx) // 2))}
    )

    key = {"pk": {"S": "basket"}}
    original = {
        **key,
        "count": {"N": "7"},
        "lines": {"L": [{"S": "apple"}]},
    }
    ddb.put_item(TableName=table, Item=original)
    tail = {":more": {"L": [{"S": "pear"}]}}

    # The expression is well formed; only the stored type of #c makes it illegal.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #c = list_append(#c, :more)",
        ExpressionAttributeNames={"#c": "count"},
        ExpressionAttributeValues=tail,
    ))
    assert (code, message) == ("ValidationException", _BAD_OPERAND), (
        f"list_append over a stored Number answered {code!r} {message!r}, expected "
        f"ValidationException {_BAD_OPERAND!r}"
    )

    # A refused action in a multi-action expression applies none of the others.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #l = list_append(#l, :more), #c = list_append(:more, #c)",
        ExpressionAttributeNames={"#c": "count", "#l": "lines"},
        ExpressionAttributeValues=tail,
    ))
    assert (code, message) == ("ValidationException", _BAD_OPERAND), (
        f"a combined append with a stored Number second operand answered {code!r} {message!r}"
    )

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == original, f"after the refusals the item reads {unchanged!r}"

    # The legal neighbour: the same function over the stored List appends.
    appended = ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #l = list_append(#l, :more)",
        ExpressionAttributeNames={"#l": "lines"},
        ExpressionAttributeValues=tail,
        ReturnValues="UPDATED_NEW",
    )["Attributes"]
    assert appended == {"lines": {"L": [{"S": "apple"}, {"S": "pear"}]}}, (
        f"list_append over the stored List returned {appended!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**original, "lines": {"L": [{"S": "apple"}, {"S": "pear"}]}}, (
        f"after the legal append the item reads {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
