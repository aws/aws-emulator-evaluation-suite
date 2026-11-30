"""transact-delete-expression-attribute-name-over-65535-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-delete-expression-attribute-name-over-65535-chars-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

LIMIT = 65535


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


def _guarded_delete(table, key, name):
    """A transactional Delete that runs only while the item lacks attribute ``name``."""
    return [
        {
            "Delete": {
                "TableName": table,
                "Key": key,
                "ConditionExpression": "attribute_not_exists(#gate)",
                "ExpressionAttributeNames": {"#gate": name},
            }
        }
    ]


def _present(ddb, table, key):
    return "Item" in ddb.get_item(TableName=table, Key=key, ConsistentRead=True)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A transactional Delete accepts an expression attribute name of 65535 characters and
    refuses one of 65536 with a validation error, leaving its item in place.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-txdn-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, table)

    at_limit = {"doc": {"S": "draft-a"}}
    over_limit = {"doc": {"S": "draft-b"}}
    for key in (at_limit, over_limit):
        ddb.put_item(TableName=table, Item={**key, "pages": {"N": "2"}})

    ddb.transact_write_items(TransactItems=_guarded_delete(table, at_limit, "q" * LIMIT))
    assert not _present(ddb, table, at_limit), "the Delete with a 65535-character name should have removed its item"

    got = _refusal(
        lambda: ddb.transact_write_items(
            TransactItems=_guarded_delete(table, over_limit, "q" * (LIMIT + 1))
        )
    )
    expected = (
        "ValidationException",
        "Attribute name is too large, must be less than 65536 bytes for key #gate",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"
    assert _present(ddb, table, over_limit), "a refused Delete must leave its item in place"

    # Legal neighbour on the same item: a short name lets the identical Delete through.
    ddb.transact_write_items(TransactItems=_guarded_delete(table, over_limit, "q"))
    assert not _present(ddb, table, over_limit), "the Delete with a one-character name should have removed its item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
