"""transact-condition-check-name-substitute-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'transact-condition-check-name-substitute-length-bounds-rejected'
GROUP = 'transactions'
SERVICES = ['dynamodb']

_LONGEST = 65535


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted but must be refused; it returned {sorted(out)!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _until_active(ddb, name: str) -> None:
    deadline = time.monotonic() + 300
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name} still {status!r} after 300 s")
        time.sleep(3)


def _probe(ddb, table: str, marker: str, substitute: str) -> dict:
    """A transaction: a ConditionCheck naming ``substitute`` through #n, then a Put of ``marker``."""
    return ddb.transact_write_items(TransactItems=[
        {"ConditionCheck": {
            "TableName": table,
            "Key": {"pk": {"S": "anchor"}},
            "ConditionExpression": "attribute_exists(#n)",
            "ExpressionAttributeNames": {"#n": substitute},
        }},
        {"Put": {"TableName": table, "Item": {"pk": {"S": marker}, "v": {"S": "written"}}}},
    ])


def _stored(ddb, table: str, pk: str) -> dict | None:
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ConditionCheck's ExpressionAttributeNames value of 65535 characters resolves to a stored
    attribute and lets the transaction commit; an empty value or one of 65536 characters is refused
    and the transaction's Put writes nothing.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-ccname-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _until_active(ddb, table)

    longest = "q" * _LONGEST
    ddb.put_item(TableName=table, Item={"pk": {"S": "anchor"}, longest: {"S": "present"}})

    _probe(ddb, table, "at-limit", longest)
    got = _stored(ddb, table, "at-limit")
    assert got == {"pk": {"S": "at-limit"}, "v": {"S": "written"}}, (
        f"a {_LONGEST}-character name substitute should let the Put commit; stored item {got!r}"
    )

    over = _refusal(lambda: _probe(ddb, table, "over-limit", "q" * (_LONGEST + 1)))
    want_over = (
        "ValidationException",
        "Attribute name is too large, must be less than 65536 bytes for key #n",
    )
    assert over == want_over, f"a {_LONGEST + 1}-character substitute gave {over!r}, expected {want_over!r}"
    assert _stored(ddb, table, "over-limit") is None, "the refused transaction's Put was written"

    empty = _refusal(lambda: _probe(ddb, table, "empty-name", ""))
    want_empty = (
        "ValidationException",
        "ExpressionAttributeNames contains invalid value: Empty attribute name for key #n",
    )
    assert empty == want_empty, f"an empty substitute gave {empty!r}, expected {want_empty!r}"
    assert _stored(ddb, table, "empty-name") is None, "the refused transaction's Put was written"

    anchor = _stored(ddb, table, "anchor")
    assert anchor is not None and anchor.get(longest) == {"S": "present"}, (
        f"the anchor item lost its {_LONGEST}-character attribute: keys {sorted(len(k) for k in (anchor or {}))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
