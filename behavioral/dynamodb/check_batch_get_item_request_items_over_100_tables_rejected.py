"""batch-get-item-request-items-over-100-tables-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-item-request-items-over-100-tables-rejected"
GROUP = "batch"
SERVICES = ["dynamodb"]

STORED = {"id": {"S": "crate-3"}, "weight": {"N": "41"}}


def _refusal(call):
    """``(code, message)`` from the ClientError ``call()`` raises; acceptance is a failure."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted but should have been refused: {outcome!r}")


def _await_active(ddb, table, *, wait_s=180):
    """Poll DescribeTable until the table reports ACTIVE; raise once ``wait_s`` has passed."""
    deadline = time.monotonic() + wait_s
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() > deadline:
            raise AssertionError(f"table not ACTIVE after {wait_s}s")
        time.sleep(2)


def _drop_table(ddb, table):
    """Delete the table and wait until it is gone; a missing table counts as gone."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 240
    while True:
        try:
            ddb.describe_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("table still present 240s after DeleteTable")
        time.sleep(2)


def _request(own, absent_names):
    """One key against the real table plus one key against each never-created table name."""
    items = {own: {"Keys": [{"id": STORED["id"]}], "ConsistentRead": True}}
    for name in absent_names:
        items[name] = {"Keys": [{"id": {"S": "nothing"}}]}
    return items


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetItem accepts a RequestItems map of 1 to 100 tables and refuses an empty map or one
    with 101 tables on its size alone, before it looks any table up.
    """
    ddb = ctx.client("dynamodb")
    # The SDK refuses an empty map locally; the service's own answer is what is graded.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-bgmap-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, table)
    ddb.put_item(TableName=table, Item=STORED)

    one = ddb.batch_get_item(RequestItems=_request(table, []))
    assert one["Responses"] == {table: [STORED]}, f"one-table batch returned {one['Responses']!r}"
    assert not one.get("UnprocessedKeys"), f"unexpected unprocessed keys {one['UnprocessedKeys']!r}"

    # 100 entries passes the size bound and then fails on the first table that does not exist.
    missing = [f"{table}-gone{i:03d}" for i in range(100)]
    got = _refusal(lambda: ddb.batch_get_item(RequestItems=_request(table, missing[:99])))
    expected = ("ResourceNotFoundException", "Requested resource not found")
    assert got == expected, f"100 tables: expected {expected!r}, got {got!r}"

    got = _refusal(lambda: ddb.batch_get_item(RequestItems=_request(table, missing)))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'RequestItems' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    )
    assert got == expected, f"101 tables: expected {expected!r}, got {got!r}"

    got = _refusal(lambda: raw.batch_get_item(RequestItems={}))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'RequestItems' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert got == expected, f"empty map: expected {expected!r}, got {got!r}"

    again = ddb.batch_get_item(RequestItems=_request(table, []))
    assert again["Responses"] == {table: [STORED]}, (
        f"after the refusals the one-table batch returned {again['Responses']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
