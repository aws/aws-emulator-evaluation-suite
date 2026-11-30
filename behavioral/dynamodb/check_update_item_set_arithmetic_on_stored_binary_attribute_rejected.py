"""update-item-set-arithmetic-on-stored-binary-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-arithmetic-on-stored-binary-attribute-rejected"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_TYPE_REFUSAL = (
    "ValidationException",
    "An operand in the update expression has an incorrect data type",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; a success raises naming the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SET path = path + :n and path - :n are refused when the stored attribute is Binary, while
    the same arithmetic on a stored Number applies; the refused update leaves the item as it was.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-binarith-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "row-1"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "payload": {"B": b"\x0a\x0b\x0c"}, "tally": {"N": "40"}},
    )
    step = {":step": {"N": "2"}}

    def update(expression: str):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression=expression,
            ExpressionAttributeValues=step, ReturnValues="UPDATED_NEW",
        )

    grown = update("SET tally = tally + :step")
    assert grown["Attributes"] == {"tally": {"N": "42"}}, (
        f"SET tally = tally + 2 on Number 40 returned {grown.get('Attributes')!r}, expected 42"
    )
    shrunk = update("SET tally = tally - :step")
    assert shrunk["Attributes"] == {"tally": {"N": "40"}}, (
        f"SET tally = tally - 2 on Number 42 returned {shrunk.get('Attributes')!r}, expected 40"
    )

    expected = {**key, "payload": {"B": b"\x0a\x0b\x0c"}, "tally": {"N": "40"}}
    for expression in ("SET payload = payload + :step", "SET payload = payload - :step"):
        got = _refusal(lambda e=expression: update(e))
        assert got == _TYPE_REFUSAL, f"{expression!r} on a Binary attribute gave {got!r}, expected {_TYPE_REFUSAL!r}"
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
        assert item == expected, f"after the refused {expression!r} the item read back as {item!r}, expected {expected!r}"

    retarget = update("SET payload = tally + :step")
    assert retarget["Attributes"] == {"payload": {"N": "42"}}, (
        f"assigning Number arithmetic over the Binary attribute returned {retarget.get('Attributes')!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["payload"] == {"N": "42"}, f"payload read back as {final.get('payload')!r} after SET payload = tally + 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
