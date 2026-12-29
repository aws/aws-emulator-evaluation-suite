"""update-item-contains-on-nested-number-fails-while-number-list-contains-it."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-contains-on-nested-number-fails-while-number-list-contains-it"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_CHECK_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _undo_unless_gone(undo, *gone: str):
    """Cleanup: ``undo()``, tolerating only the codes in ``gone``."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return act


def _delete_table_fully(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _code_and_message(call):
    """What a refused ``call`` raised as ``(code, message)``; a success raises."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional update applied, expected it refused: {resp!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains() on a Number reached through a list index or a map key is accepted but false, even
    for an equal operand, so UpdateItem fails with ConditionalCheckFailedException; the List holding
    that Number matches it by numeric value, though not as a String.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-nnum-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo_unless_gone(lambda: _delete_table_fully(ddb, table),
                                     "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    key = {"id": {"S": "num-1"}}
    stored = {**key, "scores": {"L": [{"N": "7"}, {"N": "420"}]},
              "stats": {"M": {"best": {"N": "420"}}}}
    ddb.put_item(TableName=table, Item=stored)

    names = {"#sc": "scores", "#st": "stats", "#b": "best", "#note": "note"}

    def note_if_contains(path: str, operand: dict, note: str):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #note = :note",
            ConditionExpression=f"contains({path}, :x)",
            ExpressionAttributeNames={k: v for k, v in names.items() if k in path or k == "#note"},
            ExpressionAttributeValues={":x": operand, ":note": {"S": note}},
        )

    def read():
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    refused = (
        ("#sc[1]", {"N": "420"}),
        ("#sc[1]", {"N": "42"}),
        ("#st.#b", {"N": "420"}),
        ("#st.#b", {"S": "42"}),
        ("#sc", {"S": "420"}),
    )
    for path, operand in refused:
        got = _code_and_message(note_if_contains(path, operand, path))
        assert got == _CHECK_FAILED, (
            f"contains({path}, {operand!r}): expected {_CHECK_FAILED!r}, got {got!r}"
        )
    after = read()
    assert after == stored, f"failed conditions still changed the item: {after!r}"

    note_if_contains("#sc", {"N": "420.0"}, "list-by-value")()
    after = read()
    assert after.get("note") == {"S": "list-by-value"}, (
        f"contains(scores, 420.0) on a List holding 420 did not apply: {after!r}"
    )
    assert after["scores"] == stored["scores"], f"the tested list changed to {after['scores']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
