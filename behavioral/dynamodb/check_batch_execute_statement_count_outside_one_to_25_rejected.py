"""batch-execute-statement-count-outside-one-to-25-rejected."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-execute-statement-count-outside-one-to-25-rejected'
GROUP = 'partiql-batch'
SERVICES = ['dynamodb']


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success is a failure of its own."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the batch was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 100}
    )


def _masked(message: str) -> str:
    """The message with the echoed request list, whose rendering varies, replaced by a marker."""
    return re.sub(r"^(1 validation error detected: Value ').*(' at 'statements')",
                  r"\1<request>\2", message, flags=re.S)


def _stored_keys(ddb, table: str) -> set[str]:
    keys: set[str] = set()
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        keys.update(item["sku"]["S"] for item in page["Items"])
    return keys


def _inserts(table: str, count: int, label: str) -> list[dict]:
    return [
        {
            "Statement": f'INSERT INTO "{table}" VALUE {{\'sku\': ?}}',
            "Parameters": [{"S": f"{label}-{n:02d}"}],
        }
        for n in range(count)
    ]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL batch of 26 statements or of none is refused and writes nothing, while a batch
    of exactly 25 inserts writes all 25 items.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-pqlbatch-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    over = _refusal(lambda: ddb.batch_execute_statement(Statements=_inserts(table, 26, "over")))
    assert (over[0], _masked(over[1])) == (
        "ValidationException",
        "1 validation error detected: Value '<request>' at 'statements' failed to satisfy "
        "constraint: Member must have length less than or equal to 25",
    ), f"a 26-statement batch gave {over[0]!r} {over[1][:300]!r}"
    assert _stored_keys(ddb, table) == set(), "the refused 26-statement batch wrote items"

    empty = _refusal(lambda: unchecked.batch_execute_statement(Statements=[]))
    assert empty == (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'statements' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty batch gave {empty!r}"

    answer = ddb.batch_execute_statement(Statements=_inserts(table, 25, "fit"))
    responses = answer["Responses"]
    assert len(responses) == 25, f"25 statements produced {len(responses)} responses"
    failed = [r["Error"] for r in responses if "Error" in r]
    assert failed == [], f"statements in the 25-statement batch failed: {failed!r}"

    want = {f"fit-{n:02d}" for n in range(25)}
    got = _stored_keys(ddb, table)
    assert got == want, (
        f"after the 25-statement batch the table holds {len(got)} items; "
        f"missing {sorted(want - got)!r}, unexpected {sorted(got - want)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
