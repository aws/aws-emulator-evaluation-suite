"""ddb-ltr-list-tables-cursor-lists-a-table-created-ahead-of-it-mid-walk."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-list-tables-cursor-lists-a-table-created-ahead-of-it-mid-walk"
GROUP = "table-inventory-pagination"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Limit=1 ListTables walk resumed after two tables are created mid-walk lists the one named after its cursor and not the one named before it.

    LastEvaluatedTableName is a position in name order, not a snapshot, so an inventory paging through a changing region sees new tables ahead of it.
    """
    ddb = ctx.client("dynamodb")
    tok = ctx.unique_name("sim2real-ddb-ltr-live-")
    behind, cursor, ahead, last = f"{tok}-a", f"{tok}-b", f"{tok}-c", f"{tok}-d"
    for n in (cursor, last):
        _create(ctx, ddb, n)
    for n in (cursor, last):
        _active(ddb, n)

    page = ddb.list_tables(Limit=1, ExclusiveStartTableName=tok)
    assert (page["TableNames"], page.get("LastEvaluatedTableName")) == ([cursor], cursor), (
        f"the first Limit=1 page from {tok!r} is {page!r}, expected [{cursor!r}] with that name as its cursor"
    )

    for n in (behind, ahead):
        _create(ctx, ddb, n)
    for n in (behind, ahead):
        _active(ddb, n)
    everything = sorted([behind, cursor, ahead, last])
    _poll(lambda: [n for n in ddb.list_tables(ExclusiveStartTableName=tok)["TableNames"]
                   if n.startswith(tok)],
          lambda names: names == everything, description=f"ListTables from {tok!r} lists all four tables")

    walked, start = [], page["LastEvaluatedTableName"]
    for _ in range(10):
        nxt = ddb.list_tables(Limit=1, ExclusiveStartTableName=start)
        mine = [n for n in nxt["TableNames"] if n.startswith(tok)]
        if not mine:
            break
        walked.extend(mine)
        start = nxt.get("LastEvaluatedTableName")
        if not start:
            break
    assert walked == [ahead, last], (
        f"resuming from {cursor!r} listed {walked!r}, expected [{ahead!r}, {last!r}]: the table created "
        f"ahead of the cursor is listed and the one behind it, {behind!r}, is not"
    )


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str, **extra) -> dict:
    """Create a tagged one-key on-demand table and register its delete straight after."""
    resp = ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                            Tags=[{"Key": "sim2real", "Value": CHECK}], **_KEY, **extra)
    ctx.on_cleanup(lambda: _drop(ddb, name))
    return resp


def _drop(ddb, name: str) -> None:
    """Teardown: wait for a settled table, clear deletion protection, delete; a missing table is done."""
    from botocore.exceptions import ClientError

    try:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "DELETING":
            return
        if table["TableStatus"] != "ACTIVE":
            ddb.get_waiter("table_exists").wait(TableName=name,
                                                WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        if table.get("DeletionProtectionEnabled"):
            ddb.update_table(TableName=name, DeletionProtectionEnabled=False)
            _poll(lambda: ddb.describe_table(TableName=name)["Table"],
                  lambda t: t["DeletionProtectionEnabled"] is False,
                  description=f"deletion protection on {name} cleared")
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
