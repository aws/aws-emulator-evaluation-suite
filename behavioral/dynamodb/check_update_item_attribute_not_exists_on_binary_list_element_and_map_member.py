"""update-item-attribute-not-exists-on-binary-list-element-and-map-member."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-not-exists-on-binary-list-element-and-map-member"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED_CONDITION = ("ConditionalCheckFailedException", "The conditional request failed")


def _safe_undo(undo, *absent_codes: str):
    """Teardown wrapper: swallow only the resource's not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _delete_and_wait(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal_of(call):
    """``(code, message)`` from a refused ``call``; a successful call is an assertion failure."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update applied, but its condition should have failed: {resp!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_not_exists() on a Binary list element or map member fails while it is stored and
    holds for an index past the list's end, and holds for the map member once REMOVE has dropped it.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-bnx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_safe_undo(lambda: _delete_and_wait(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    key = {"id": {"S": "bin-1"}}
    chunks = {"L": [{"B": b"\x00\x01"}, {"B": b"\xff"}]}
    meta = {"M": {"digest": {"B": b"\x10\x20\x30"}, "kind": {"S": "raw"}}}
    ddb.put_item(TableName=table, Item={**key, "chunks": chunks, "meta": meta})
    names = {"#c": "chunks", "#m": "meta", "#d": "digest", "#s": "stamp"}

    def used(path: str) -> dict:
        return {k: v for k, v in names.items() if k in path or k == "#s"}

    def stamp_if_absent(path: str, stamp: str):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #s = :stamp",
            ConditionExpression=f"attribute_not_exists({path})",
            ExpressionAttributeNames=used(path),
            ExpressionAttributeValues={":stamp": {"S": stamp}},
        )

    def read():
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    for path in ("#c[1]", "#m.#d"):
        got = _refusal_of(stamp_if_absent(path, path))
        assert got == _FAILED_CONDITION, (
            f"attribute_not_exists({path}) on a stored Binary: expected {_FAILED_CONDITION!r}, "
            f"got {got!r}"
        )
    item = read()
    assert "stamp" not in item, f"a failed attribute_not_exists still wrote stamp: {item!r}"

    stamp_if_absent("#c[2]", "past-end")()
    item = read()
    assert item.get("stamp") == {"S": "past-end"}, (
        f"attribute_not_exists(chunks[2]) on a two-element list did not apply: {item!r}"
    )
    assert item["chunks"] == chunks, f"the tested list changed to {item['chunks']!r}"

    ddb.update_item(TableName=table, Key=key, UpdateExpression="REMOVE #m.#d",
                    ExpressionAttributeNames={"#m": "meta", "#d": "digest"})
    stamp_if_absent("#m.#d", "member-removed")()
    item = read()
    assert item.get("stamp") == {"S": "member-removed"}, (
        f"attribute_not_exists(meta.digest) after REMOVE did not apply: {item!r}"
    )
    assert item["meta"] == {"M": {"kind": {"S": "raw"}}}, (
        f"REMOVE meta.digest left meta as {item['meta']!r}, expected only kind"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
