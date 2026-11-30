"""update-item-ordering-comparison-with-null-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-ordering-comparison-with-null-operand-rejected"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_ORDERING = ("<", "<=", ">", ">=")
_NULL = {"NULL": True}


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


def _drop_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateItem refuses <, <=, > and >= against a NULL value with ValidationException, on a
    present or absent key, while a stored NULL compared to a number is merely false.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-nullcmp-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "row"}}
    absent_key = {"pk": {"S": "never-written"}}
    original = {"pk": {"S": "row"}, "n": {"N": "5"}, "gone": _NULL, "note": {"S": "original"}}
    ddb.put_item(TableName=table, Item=original)

    def read(k):
        return ddb.get_item(TableName=table, Key=k, ConsistentRead=True).get("Item")

    def update(k, condition, values):
        return ddb.update_item(
            TableName=table, Key=k, UpdateExpression="SET note = :note",
            ConditionExpression=condition,
            ExpressionAttributeValues={":note": {"S": "changed"}, **values},
        )

    # Legal neighbour: equality against a NULL value is accepted and matches the stored NULL.
    update(key, "gone = :nul", {":nul": _NULL})
    after_eq = read(key)
    assert after_eq == {**original, "note": {"S": "changed"}}, (
        f"'gone = :nul' with a NULL value should apply the update; item is {after_eq!r}"
    )
    ddb.put_item(TableName=table, Item=original)

    for op in _ORDERING:
        want = (
            "ValidationException",
            "1 validation error detected: Invalid ConditionExpression: Incorrect operand type "
            "for operator or function; "
            f"operator or function: {op}, operand type: NULL",
        )
        got = _refusal(lambda op=op: update(key, f"n {op} :nul", {":nul": _NULL}))
        assert got == want, f"'n {op} :nul' with a NULL value gave {got!r}, expected {want!r}"
        got_absent = _refusal(lambda op=op: update(absent_key, f"n {op} :nul", {":nul": _NULL}))
        assert got_absent == want, (
            f"'n {op} :nul' on an absent key gave {got_absent!r}, expected {want!r}"
        )

    # A stored NULL is only known at evaluation time: the comparison is false, not invalid.
    stored = _refusal(lambda: update(key, "gone < :ten", {":ten": {"N": "10"}}))
    assert stored == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"'gone < :ten' against a stored NULL gave {stored!r}"
    )

    held = read(key)
    assert held == original, f"refused updates changed the item to {held!r}, expected {original!r}"
    phantom = read(absent_key)
    assert phantom is None, f"a refused update on an absent key created {phantom!r}"

    update(key, "n < :ten", {":ten": {"N": "10"}})
    final = read(key)
    assert final == {**original, "note": {"S": "changed"}}, (
        f"'n < :ten' with a number value should apply the update; item is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
