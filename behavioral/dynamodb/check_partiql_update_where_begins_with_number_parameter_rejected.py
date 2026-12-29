"""partiql-update-where-begins-with-number-parameter-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-begins-with-number-parameter-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]


def _refused(call):
    """The (code, message) pair ``call`` fails with; a statement that runs fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the statement was expected to be refused but ran: {out!r}")


def _delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE whose WHERE begins_with takes a Number parameter is refused and the item is
    unchanged; the same digits passed as a String parameter apply the SET.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.beginswith.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-qlbwn-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_table(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "invoice-77"}}
    seeded = {**key, "ref": {"S": "9031-A"}, "state": {"S": "open"}}
    ddb.put_item(TableName=table, Item=seeded)
    statement = f"UPDATE \"{table}\" SET state = 'paid' WHERE pk = 'invoice-77' AND begins_with(ref, ?)"

    got = _refused(lambda: ddb.execute_statement(Statement=statement, Parameters=[{"N": "9031"}]))
    assert got == (
        "ValidationException",
        "Incorrect operand type for operator or function; operator or function: begins_with, operand type: N",
    ), f"a Number parameter to begins_with in an UPDATE WHERE answered {got!r}"

    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert held == seeded, f"the refused UPDATE changed the item to {held!r}, expected {seeded!r}"

    ddb.execute_statement(Statement=statement, Parameters=[{"S": "9031"}])
    paid = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    expected = {**seeded, "state": {"S": "paid"}}
    assert paid == expected, f"the String-parameter UPDATE left {paid!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
