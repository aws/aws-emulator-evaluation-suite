"""partiql-update-arithmetic-on-stored-number-set-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-arithmetic-on-stored-number-set-rejected"
GROUP = "partiql-update"
SERVICES = ["dynamodb"]

_BAD_OPERAND = "An operand in the update expression has an incorrect data type"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _statement_refusal(call) -> tuple:
    """(code, message) of a refused statement; a statement that runs is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the statement was expected to be refused but ran: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE adding to or subtracting from a stored number set is refused and leaves the
    item as it was, while the same arithmetic on a Number and SET_ADD on the set both apply.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqns-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "ledger"}}
    ddb.put_item(TableName=table, Item={**key, "total": {"N": "10"}, "codes": {"NS": ["3", "7"]}})

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    ddb.execute_statement(
        Statement=f'UPDATE "{table}" SET total = total + ? WHERE pk = ?',
        Parameters=[{"N": "1"}, {"S": "ledger"}],
    )
    after_control = stored()
    assert after_control.get("total") == {"N": "11"}, (
        f"adding 1 to the Number total left {after_control.get('total')!r}, expected 11"
    )

    for operator in ("+", "-"):
        got = _statement_refusal(lambda op=operator: ddb.execute_statement(
            Statement=f'UPDATE "{table}" SET codes = codes {op} ? WHERE pk = ?',
            Parameters=[{"N": "1"}, {"S": "ledger"}],
        ))
        assert got == ("ValidationException", _BAD_OPERAND), (
            f"codes {operator} 1 on a stored number set answered {got!r}, "
            f"expected ('ValidationException', {_BAD_OPERAND!r})"
        )
        unchanged = stored()
        assert set(unchanged) == {"pk", "total", "codes"} and unchanged["total"] == {"N": "11"} \
                and sorted(unchanged["codes"].get("NS", []), key=int) == ["3", "7"], (
            f"the refused codes {operator} 1 changed the item to {unchanged!r}"
        )

    ddb.execute_statement(
        Statement=f'UPDATE "{table}" SET codes = set_add(codes, <<5>>) WHERE pk = ?',
        Parameters=[{"S": "ledger"}],
    )
    merged = stored()
    assert sorted(merged["codes"]["NS"], key=int) == ["3", "5", "7"], (
        f"set_add of 5 left codes {merged['codes']!r}, expected the number set 3, 5, 7"
    )
    assert merged.get("total") == {"N": "11"}, f"set_add changed total to {merged.get('total')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
