"""partiql-update-set-delete-on-stored-number-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-set-delete-on-stored-number-rejected"
GROUP = "partiql-update-operand-types"
SERVICES = ["dynamodb"]

_OPERAND_TYPE = "An operand in the update expression has an incorrect data type"


def _poll_attempts(ctx) -> int:
    """Waiter attempts at 2 s each that fit the check's remaining time, at least 15."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return max(15, int((left - 40.0) / 2))


def _refusal(call) -> tuple[str, str]:
    """(code, message) the statement is refused with; an accepted statement fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the statement was expected to be refused but returned {answer!r}")


def _drop_table(ctx, ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _poll_attempts(ctx)}
    )


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE applying set_delete to an attribute stored as a Number is refused and the
    Number keeps its value, while the same set_delete over a stored Number Set removes the member.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-pqsdn-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ctx, ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _poll_attempts(ctx)}
    )

    key = {"pk": {"S": "tally-4"}}
    ddb.put_item(TableName=table, Item={**key, "total": {"N": "5"}, "seen": {"NS": ["5", "9"]}})

    def drop_five(attr: str):
        return lambda: ddb.execute_statement(
            Statement=f'UPDATE "{table}" SET {attr} = set_delete({attr}, <<5>>) WHERE pk = ?',
            Parameters=[key["pk"]],
        )

    code, message = _refusal(drop_five("total"))
    assert (code, message) == ("ValidationException", _OPERAND_TYPE), (
        f"set_delete over the stored Number answered {code!r} {message!r}, "
        f"expected ValidationException {_OPERAND_TYPE!r}"
    )

    after_refusal = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusal["total"] == {"N": "5"}, (
        f"the refused statement left total as {after_refusal.get('total')!r}, expected 5"
    )
    assert sorted(after_refusal["seen"]["NS"]) == ["5", "9"], (
        f"the refused statement left seen as {after_refusal.get('seen')!r}, expected {{5, 9}}"
    )

    drop_five("seen")()
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**key, "total": {"N": "5"}, "seen": {"NS": ["9"]}}
    assert final == expected, (
        f"after set_delete over the stored Number Set a consistent read returned {final!r}, "
        f"expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
