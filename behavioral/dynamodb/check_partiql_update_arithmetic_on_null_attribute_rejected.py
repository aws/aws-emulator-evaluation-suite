"""partiql-update-arithmetic-on-null-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-arithmetic-on-null-attribute-rejected"
GROUP = "update-expression-types"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _statement_refusal(call):
    """(code, message) of a refused ExecuteStatement; a statement that runs raises instead."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the statement was expected to be refused but it returned {reply!r}")


def _delete_owned_table(ddb, name):
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE whose SET adds to an attribute stored as NULL is refused and changes
    nothing; the same statement against a Number attribute of that item applies the sum.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqnull-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_owned_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(_time_left(ctx) // 4))}
    )

    key = {"id": {"S": "pq-row"}}
    ddb.put_item(TableName=table, Item={**key, "blank": {"NULL": True}, "total": {"N": "20"}})

    code, message = _statement_refusal(lambda: ddb.execute_statement(
        Statement=f'UPDATE "{table}" SET blank = blank + ? WHERE id = ?',
        Parameters=[{"N": "2"}, {"S": "pq-row"}],
    ))
    assert (code, message) == ("ValidationException", _WRONG_TYPE), (
        f"PartiQL SET blank = blank + ? with blank stored as NULL answered {(code, message)!r}, "
        f"expected ('ValidationException', {_WRONG_TYPE!r})"
    )

    same = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert same == {**key, "blank": {"NULL": True}, "total": {"N": "20"}}, (
        f"the refused PartiQL UPDATE changed the item to {same!r}"
    )

    # The legal neighbour: the same statement shape on the Number attribute.
    ddb.execute_statement(
        Statement=f'UPDATE "{table}" SET total = total + ? WHERE id = ?',
        Parameters=[{"N": "2"}, {"S": "pq-row"}],
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final == {**key, "blank": {"NULL": True}, "total": {"N": "22"}}, (
        f"the accepted PartiQL UPDATE left {final!r}, expected total 22 and blank still NULL"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
