"""update-set-arithmetic-on-number-set-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-set-arithmetic-on-number-set-rejected"
GROUP = "update-expression-types"
SERVICES = ["dynamodb"]

_WRONG_TYPE = "An operand in the update expression has an incorrect data type"


def _fails_with(call):
    """Code and message of the refusal ``call`` meets; an accepted call raises AssertionError."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update should have been refused but returned {resp!r}")


def _max_attempts(ctx) -> int:
    """2 s waiter polls within the time left, at least 15."""
    budget = (ctx.time_left() or 300.0) - 30.0
    return max(15, int(budget / 2))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SET arithmetic is refused at update time when its path holds a Number Set, for + and -, and
    the set is untouched; ADD still unions into it, and arithmetic works once it holds a Number.
    """
    ddb = ctx.client("dynamodb")
    tbl = ctx.unique_name("sim2real-ns-math-")
    ddb.create_table(
        TableName=tbl,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _gone() -> None:
        try:
            ddb.delete_table(TableName=tbl)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=tbl, WaiterConfig={"Delay": 2, "MaxAttempts": _max_attempts(ctx)}
        )

    ctx.on_cleanup(_gone)
    ddb.get_waiter("table_exists").wait(
        TableName=tbl, WaiterConfig={"Delay": 2, "MaxAttempts": _max_attempts(ctx)}
    )

    key = {"acct": {"S": "ledger-a"}}
    ddb.put_item(TableName=tbl, Item={**key, "balance": {"N": "100"}, "codes": {"NS": ["3", "7"]}})
    five = {":d": {"N": "5"}}

    # Legal neighbour: the same arithmetic on a Number attribute.
    ok = ddb.update_item(TableName=tbl, Key=key, UpdateExpression="SET balance = balance - :d",
                         ExpressionAttributeValues=five, ReturnValues="UPDATED_NEW")
    assert ok["Attributes"] == {"balance": {"N": "95"}}, (
        f"100 - 5 returned {ok['Attributes']!r}, expected balance 95"
    )

    for expr in ("SET codes = codes + :d", "SET codes = codes - :d", "SET balance = codes + :d"):
        got = _fails_with(lambda e=expr: ddb.update_item(
            TableName=tbl, Key=key, UpdateExpression=e, ExpressionAttributeValues=five,
        ))
        assert got == ("ValidationException", _WRONG_TYPE), (
            f"{expr!r} with codes a Number Set answered {got!r}, expected "
            f"{('ValidationException', _WRONG_TYPE)!r}"
        )

    # A Number Set value operand is refused by the parser, naming the operator.
    got = _fails_with(lambda: ddb.update_item(
        TableName=tbl, Key=key, UpdateExpression="SET balance = balance + :set",
        ExpressionAttributeValues={":set": {"NS": ["5"]}},
    ))
    parsed = ("1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
              "operator or function; operator or function: +, operand type: NS")
    assert got == ("ValidationException", parsed), (
        f"a Number Set value operand answered {got!r}, expected {('ValidationException', parsed)!r}"
    )

    item = ddb.get_item(TableName=tbl, Key=key, ConsistentRead=True)["Item"]
    assert item.get("balance") == {"N": "95"} and sorted(item["codes"]["NS"]) == ["3", "7"], (
        f"refused updates changed the item: balance={item.get('balance')!r} "
        f"codes={item.get('codes')!r}, expected 95 and {{3, 7}}"
    )

    # ADD is the operation that grows a Number Set.
    ddb.update_item(TableName=tbl, Key=key, UpdateExpression="ADD codes :more",
                    ExpressionAttributeValues={":more": {"NS": ["5"]}})
    item = ddb.get_item(TableName=tbl, Key=key, ConsistentRead=True)["Item"]
    assert sorted(item["codes"]["NS"]) == ["3", "5", "7"], (
        f"ADD of {{5}} left codes {item.get('codes')!r}, expected {{3, 5, 7}}"
    )

    # Restore: once codes holds a Number, the refused expression applies.
    ddb.update_item(TableName=tbl, Key=key, UpdateExpression="SET codes = :n",
                    ExpressionAttributeValues={":n": {"N": "12"}})
    ddb.update_item(TableName=tbl, Key=key, UpdateExpression="SET codes = codes + :d",
                    ExpressionAttributeValues=five)
    item = ddb.get_item(TableName=tbl, Key=key, ConsistentRead=True)["Item"]
    assert item.get("codes") == {"N": "17"}, (
        f"12 + 5 on codes left {item.get('codes')!r}, expected {{'N': '17'}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
