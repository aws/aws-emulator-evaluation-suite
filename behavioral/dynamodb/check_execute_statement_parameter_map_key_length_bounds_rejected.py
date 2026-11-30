"""execute-statement-parameter-map-key-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'execute-statement-parameter-map-key-length-bounds-rejected'
GROUP = 'partiql'
SERVICES = ['dynamodb']

_WIDEST = 65535


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the statement was accepted but must be refused; it returned {sorted(out)!r}")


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


def _insert(ddb, table: str, pk: str, map_key: str) -> dict:
    """INSERT one item whose ``doc`` attribute is a parameter map holding the single key ``map_key``."""
    return ddb.execute_statement(
        Statement=f"INSERT INTO \"{table}\" VALUE {{'pk': ?, 'doc': ?}}",
        Parameters=[{"S": pk}, {"M": {map_key: {"N": "7"}}}],
    )


def _stored(ddb, table: str, pk: str) -> dict | None:
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL INSERT parameter map whose key is 1 or 65535 characters is stored as sent; an empty
    key or one of 65536 characters refuses the statement and stores no item.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-pqmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _until_active(ddb, table)

    _insert(ddb, table, "one-char", "k")
    got = _stored(ddb, table, "one-char")
    assert got == {"pk": {"S": "one-char"}, "doc": {"M": {"k": {"N": "7"}}}}, (
        f"a one-character map key should round-trip; stored item {got!r}"
    )

    widest = "m" * _WIDEST
    _insert(ddb, table, "widest", widest)
    got = _stored(ddb, table, "widest")
    keys = sorted(len(k) for k in (got or {}).get("doc", {}).get("M", {}))
    assert keys == [_WIDEST], f"a {_WIDEST}-character map key should be stored; stored key lengths {keys!r}"
    assert got["doc"]["M"][widest] == {"N": "7"}, f"the widest key's value changed: {got['doc']['M'][widest]!r}"

    over = _refusal(lambda: _insert(ddb, table, "too-wide", "m" * (_WIDEST + 1)))
    want_over = ("ValidationException", "Attribute name is too large, must be less than 65536 bytes")
    assert over == want_over, f"a {_WIDEST + 1}-character map key gave {over!r}, expected {want_over!r}"
    assert _stored(ddb, table, "too-wide") is None, "the refused INSERT stored an item"

    empty = _refusal(lambda: _insert(ddb, table, "empty-key", ""))
    want_empty = ("ValidationException", "Empty attribute name")
    assert empty == want_empty, f"an empty map key gave {empty!r}, expected {want_empty!r}"
    assert _stored(ddb, table, "empty-key") is None, "the refused INSERT stored an item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
