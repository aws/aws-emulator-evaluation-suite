"""ddb-wf-reset-and-reseed-converges-to-the-same-state."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-reset-and-reseed-converges-to-the-same-state"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Seeding, clearing and re-seeding a table is idempotent: every pass lands on the same state.

    Deletes must leave no item a later scan returns, and a Put on an existing key overwrites.
    """
    name = _table(ctx)

    first = _seed_then_read(ctx, name)
    assert len(first) == len(_ITEMS), (
        f"the first seeding produced {len(first)} items, expected {len(_ITEMS)}: {first!r}"
    )

    # Re-seed WITHOUT clearing: a Put on an existing key must overwrite, never append.
    again = _seed_then_read(ctx, name)
    assert again == first, (
        f"re-seeding the same keys produced {again!r}, not the original {first!r} -- a repeated "
        f"Put must overwrite, and an estate that doubled would change every count derived from it"
    )

    cleared = _clear_then_read(ctx, name)
    assert cleared == {}, (
        f"clearing the table left {cleared!r}; a scan after the deletes must return nothing, and a "
        f"delete that leaves readable tombstones lands here"
    )

    restored = _seed_then_read(ctx, name)
    assert restored == first, (
        f"the reset converged to {restored!r}, not the pre-clear state {first!r}"
    )
    want = {(i, t): (w, s) for i, t, w, s in _ITEMS}
    assert restored == want, f"the converged state is {restored!r}, expected {want!r}"


def _table(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-reset-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


def _read_all(ctx, table: str) -> dict:
    out: dict = {}
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            out[(item["id"]["S"], item["timestamp"]["S"])] = (
                item["workflowId"]["S"], item["status"]["S"])
    return out


def _seed_then_read(ctx, table: str) -> dict:
    ddb = ctx.client("dynamodb")
    ddb.batch_write_item(RequestItems={table: [
        {"PutRequest": {"Item": {"id": {"S": i}, "timestamp": {"S": t},
                                 "workflowId": {"S": w}, "status": {"S": s}}}}
        for i, t, w, s in _ITEMS]})
    return _read_all(ctx, table)


def _clear_then_read(ctx, table: str) -> dict:
    ddb = ctx.client("dynamodb")
    for key in list(_read_all(ctx, table)):
        ddb.delete_item(TableName=table,
                        Key={"id": {"S": key[0]}, "timestamp": {"S": key[1]}})
    return _read_all(ctx, table)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
