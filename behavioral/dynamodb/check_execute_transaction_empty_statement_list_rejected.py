"""execute-transaction-empty-statement-list-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-empty-statement-list-rejected"
GROUP = "partiql"
SERVICES = ["dynamodb"]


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


def _item_keys(ddb, table):
    """Every partition key value in the table, read with strong consistency."""
    keys, start = set(), None
    while True:
        kwargs = {"TableName": table, "ConsistentRead": True}
        if start:
            kwargs["ExclusiveStartKey"] = start
        page = ddb.scan(**kwargs)
        keys.update(i["sku"]["S"] for i in page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            return keys


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteTransaction with an empty TransactStatements list is refused by the service with a
    length validation error, while a one-statement transaction (the lower bound) commits.
    """
    ddb = ctx.client("dynamodb")
    # The SDK refuses an empty list locally; the service's own answer is what is graded.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-etxe-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, table)

    insert = f"INSERT INTO \"{table}\" VALUE {{'sku': ?, 'bin': ?}}"
    raw.execute_transaction(
        TransactStatements=[{"Statement": insert, "Parameters": [{"S": "widget-1"}, {"N": "12"}]}]
    )
    got = ddb.get_item(TableName=table, Key={"sku": {"S": "widget-1"}}, ConsistentRead=True)
    assert got.get("Item") == {"sku": {"S": "widget-1"}, "bin": {"N": "12"}}, (
        f"a single-statement transaction should have inserted the item; read {got.get('Item')!r}"
    )

    code, msg = _refusal(lambda: raw.execute_transaction(TransactStatements=[]))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'transactStatements' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    )
    assert (code, msg) == expected, f"expected {expected!r}, got {(code, msg)!r}"

    keys = _item_keys(ddb, table)
    assert keys == {"widget-1"}, f"the table should still hold only the committed item; holds {sorted(keys)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
