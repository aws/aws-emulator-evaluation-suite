"""batch-execute-statement-map-parameter-key-over-65535-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-map-parameter-key-over-65535-rejected"
GROUP = "partiql-limits"
SERVICES = ["dynamodb"]

_LIMIT = 65535


def _await_active(ddb, table: str) -> None:
    """Poll DescribeTable until the table reports ACTIVE."""
    deadline = time.monotonic() + 180
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table!r} still {status!r} after 180 s")
        time.sleep(2)


def _drop_table(ddb, table: str) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _insert(table: str, pk: str, key: str) -> dict:
    """One INSERT statement whose second parameter is a map holding ``key``."""
    return {
        "Statement": f"INSERT INTO \"{table}\" VALUE {{'pk': ?, 'doc': ?}}",
        "Parameters": [{"S": pk}, {"M": {key: {"S": "payload"}}}],
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchExecuteStatement stores a 65535-character map parameter key and fails the slot of a
    65536-character one with nothing written, while the sibling statement in the same batch runs.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bes-mapkey-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, table)

    at_limit = "k" * _LIMIT
    ok = ddb.batch_execute_statement(Statements=[_insert(table, "at-limit", at_limit)])
    slot = ok["Responses"][0]
    assert "Error" not in slot, f"a {_LIMIT}-character map key must be accepted; slot was {slot!r}"
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": "at-limit"}}, ConsistentRead=True)
    doc = stored.get("Item", {}).get("doc", {}).get("M")
    assert doc is not None, f"the at-limit item must be readable with its map; got {stored.get('Item')!r}"
    lengths = sorted(len(k) for k in doc)
    assert lengths == [_LIMIT], f"stored map keys must be one of {_LIMIT} characters; got lengths {lengths!r}"
    assert doc[at_limit] == {"S": "payload"}, f"the at-limit map value must read back; got {doc[at_limit]!r}"

    over = "k" * (_LIMIT + 1)
    mixed = ddb.batch_execute_statement(
        Statements=[_insert(table, "over-limit", over), _insert(table, "sibling", at_limit)]
    )
    slots = mixed["Responses"]
    assert len(slots) == 2, f"one response per statement is owed; got {len(slots)}"
    err = slots[0].get("Error")
    assert err is not None, f"a {_LIMIT + 1}-character map key must fail its slot; slot was {str(slots[0])[:200]!r}"
    got = (err.get("Code"), err.get("Message"))
    assert got == ("ValidationError", "Attribute name is too large, must be less than 65536 bytes"), (
        f"slot error for the over-long key: expected ValidationError with the size message, got {got!r}"
    )
    assert "Error" not in slots[1], f"the valid sibling statement must succeed; slot was {slots[1]!r}"
    absent = ddb.get_item(TableName=table, Key={"pk": {"S": "over-limit"}}, ConsistentRead=True)
    assert "Item" not in absent, f"the refused statement must write nothing; read {str(absent.get('Item'))[:200]!r}"
    sibling = ddb.get_item(TableName=table, Key={"pk": {"S": "sibling"}}, ConsistentRead=True)
    sib_doc = sibling.get("Item", {}).get("doc", {}).get("M", {})
    assert at_limit in sib_doc, f"the sibling item must be stored with its map; got keys of lengths {sorted(len(k) for k in sib_doc)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
