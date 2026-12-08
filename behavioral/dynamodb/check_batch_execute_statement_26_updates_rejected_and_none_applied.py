"""batch-execute-statement-26-updates-rejected-and-none-applied."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-26-updates-rejected-and-none-applied"
GROUP = "partiql-batch"
SERVICES = ["dynamodb"]

_ROWS = 26


def _key(n: int) -> str:
    return f"acct-{n:02d}"


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _remove(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _balances(ddb, table: str) -> dict:
    """key -> balance for every stored row, strongly consistent."""
    found: dict = {}
    args = {"TableName": table, "ConsistentRead": True}
    while True:
        page = ddb.scan(**args)
        found.update({i["acct"]["S"]: i["balance"]["N"] for i in page["Items"]})
        if "LastEvaluatedKey" not in page:
            return found
        args["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _without_echo(message: str) -> str:
    """The message with the echoed request list, an internal rendering of the input, elided."""
    return re.sub(r"^(1 validation error detected: Value ').*(' at 'statements')", r"\1<statements>\2",
                  message, flags=re.S)


def _credit(table: str, n: int) -> dict:
    return {
        "Statement": f'UPDATE "{table}" SET balance = balance + ? WHERE acct = ?',
        "Parameters": [{"N": "5"}, {"S": _key(n)}],
    }


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL batch of 26 updates to existing items is refused whole and changes no item, while
    the same updates sent as 25 plus 1 all apply: the 25-statement cap binds updates too.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bes-cap-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _remove(ddb, t))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for n in range(_ROWS):
        ddb.put_item(TableName=table, Item={"acct": {"S": _key(n)}, "balance": {"N": "100"}})
    seeded = {_key(n): "100" for n in range(_ROWS)}
    assert _balances(ddb, table) == seeded, "the seeded rows did not all read back at balance 100"

    batch = [_credit(table, n) for n in range(_ROWS)]
    code, message = _refusal(lambda: ddb.batch_execute_statement(Statements=batch))
    expected = (
        "1 validation error detected: Value '<statements>' at 'statements' failed to satisfy constraint: "
        "Member must have length less than or equal to 25"
    )
    assert (code, _without_echo(message)) == ("ValidationException", expected), (
        f"a 26-update batch gave {code!r} {_without_echo(message)[:300]!r}"
    )
    after_refusal = _balances(ddb, table)
    assert after_refusal == seeded, (
        f"the refused batch changed rows: {sorted(k for k in seeded if after_refusal.get(k) != '100')!r}"
    )

    head = ddb.batch_execute_statement(Statements=batch[:25])["Responses"]
    assert len(head) == 25 and not [r for r in head if "Error" in r], (
        f"the first 25 updates did not all succeed: {[r for r in head if 'Error' in r]!r}"
    )
    tail = ddb.batch_execute_statement(Statements=batch[25:])["Responses"]
    assert len(tail) == 1 and "Error" not in tail[0], f"the 26th update alone failed: {tail!r}"

    credited = {_key(n): "105" for n in range(_ROWS)}
    final = _balances(ddb, table)
    assert final == credited, (
        f"after 25 + 1 updates rows differ from 105: "
        f"{ {k: v for k, v in final.items() if v != '105'}!r}, missing {sorted(set(credited) - set(final))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
