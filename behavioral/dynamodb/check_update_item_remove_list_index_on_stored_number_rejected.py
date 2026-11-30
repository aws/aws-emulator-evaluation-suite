"""update-item-remove-list-index-on-stored-number-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-remove-list-index-on-stored-number-rejected"
GROUP = "update-expression-paths"
SERVICES = ["dynamodb"]

_PATH_REFUSED = "The document path provided in the update expression is invalid for update"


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
    """REMOVE of an index path whose attribute holds a stored Number is refused, also alongside a
    legal REMOVE in the same expression, and the item is untouched; on a List it removes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-rmidx-num-")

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

    key = {"pk": {"S": "gauge"}}
    original = {
        **key,
        "reading": {"N": "42"},
        "history": {"L": [{"N": "40"}, {"N": "41"}]},
    }
    ddb.put_item(TableName=table, Item=original)

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE reading[0]",
    ))
    assert (code, message) == ("ValidationException", _PATH_REFUSED), (
        f"REMOVE reading[0] over a stored Number answered {code!r} {message!r}, expected "
        f"ValidationException {_PATH_REFUSED!r}"
    )

    # The legal REMOVE beside it is not applied when one path is refused.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE history[0], reading[0]",
    ))
    assert (code, message) == ("ValidationException", _PATH_REFUSED), (
        f"REMOVE history[0], reading[0] answered {code!r} {message!r}, expected "
        f"ValidationException {_PATH_REFUSED!r}"
    )

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert unchanged == original, f"after the refusals the item reads {unchanged!r}"

    # The legal neighbour: the same index removal on the stored List shifts its elements.
    old = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE history[0]",
        ReturnValues="UPDATED_OLD",
    )["Attributes"]
    assert old == {"history": {"L": [{"N": "40"}]}}, (
        f"UPDATED_OLD for REMOVE history[0] returned {old!r}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**original, "history": {"L": [{"N": "41"}]}}, (
        f"after the legal REMOVE the item reads {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
