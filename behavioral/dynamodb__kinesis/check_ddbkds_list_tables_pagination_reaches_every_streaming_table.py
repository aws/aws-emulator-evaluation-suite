"""ddbkds-list-tables-pagination-reaches-every-streaming-table."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddbkds-list-tables-pagination-reaches-every-streaming-table"
GROUP = "streaming-destination-inventory"
SERVICES = ["dynamodb", "kinesis"]


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListTables one name at a time still reaches every table, continuing exactly where
    LastEvaluatedTableName/ExclusiveStartTableName left off with no table skipped or repeated: the
    inventory and the streaming-destination derivation built from it equal an unpaged listing's."""
    tok = ctx.unique_name("sim2real-ddbkds-")
    names = [f"{tok}-{i}" for i in range(4)]
    for name in names:
        _make_table(ctx, name)
    arn = _make_stream(ctx, f"{tok}-cdc")
    _wait_tables(ctx, names)
    ddb = ctx.client("dynamodb")
    for name in names[1::2]:
        ddb.enable_kinesis_streaming_destination(TableName=name, StreamArn=arn)
    for name in names[1::2]:
        _settle(ctx, name, want={arn: "ACTIVE"})

    paged, pages = _tables_with_prefix(ctx, tok, limit=1)
    assert paged == sorted(names), f"the paged listing under {tok!r} is {paged!r}, expected {names!r}"
    assert pages >= len(names), (
        f"ListTables(Limit=1) reached {len(names)} tables in only {pages} pages"
    )
    unpaged, _ = _tables_with_prefix(ctx, tok)
    assert unpaged == paged, f"paged {paged!r} and unpaged {unpaged!r} listings disagree"

    found = {}
    for name in paged:
        active = sorted(d["StreamArn"] for d in _destinations(ctx, name)
                        if d["DestinationStatus"] == "ACTIVE")
        if active:
            found[name] = active
    want = {name: [arn] for name in names[1::2]}
    assert found == want, f"the paged derivation selected {found!r}, expected {want!r}"


_STATUS_DEADLINE_S = 600
_SETTLED = ("ACTIVE", "DISABLED", "ENABLE_FAILED")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; RAISES on timeout, never returns a stale value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _make_table(ctx, name: str, *, region: str | None = None) -> str:
    """A minimal on-demand table, its delete registered before anything can fail."""
    ddb = ctx.client("dynamodb", region=region)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ctx.client("dynamodb", region=region).delete_table(TableName=name))
    return name


def _wait_tables(ctx, names, *, region: str | None = None) -> None:
    ddb = ctx.client("dynamodb", region=region)
    for name in names:
        status = _poll(lambda n=name: ddb.describe_table(TableName=n)["Table"]["TableStatus"],
                       lambda s: s == "ACTIVE", timeout_s=180.0,
                       description=f"table {name} ACTIVE")
        assert status == "ACTIVE", f"table {name} is {status!r}"


def _make_stream(ctx, name: str, *, region: str | None = None) -> str:
    """A one-shard Kinesis data stream, deleted at teardown. Returns its ARN once ACTIVE."""
    kin = ctx.client("kinesis", region=region)
    kin.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: ctx.client("kinesis", region=region).delete_stream(
        StreamName=name, EnforceConsumerDeletion=True))
    summary = _poll(
        lambda: kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", timeout_s=180.0,
        description=f"stream {name} ACTIVE")
    return summary["StreamARN"]


def _destinations(ctx, table: str, *, region: str | None = None) -> list:
    return ctx.client("dynamodb", region=region).describe_kinesis_streaming_destination(
        TableName=table)["KinesisDataStreamDestinations"]


def _settle(ctx, table: str, *, region: str | None = None, want: dict | None = None) -> list:
    """Poll until every destination on `table` is in a settled status (and, given `want`, until the
    {StreamArn: status} map equals it). DescribeKinesisStreamingDestination is eventually
    consistent -- it was measured still answering ACTIVE straight after a Disable returned
    DISABLING -- so the first read after a transition is never the one asserted."""
    def ok(dests):
        if any(d["DestinationStatus"] not in _SETTLED for d in dests):
            return False
        return want is None or {d["StreamArn"]: d["DestinationStatus"] for d in dests} == want
    return _poll(lambda: _destinations(ctx, table, region=region), ok,
                 timeout_s=float(_STATUS_DEADLINE_S), interval_s=5.0,
                 description=f"the streaming destinations on {table} settle"
                             + (f" to {want!r}" if want is not None else ""))


def _tables_with_prefix(ctx, prefix: str, *, region: str | None = None, limit: int | None = None):
    """Every table name under `prefix`, following LastEvaluatedTableName. Returns (names, pages).

    Restricted to this run's own token, since the account is shared across concurrent runs."""
    ddb = ctx.client("dynamodb", region=region)
    names, pages, start = [], 0, None
    while True:
        kwargs = {}
        if limit is not None:
            kwargs["Limit"] = limit
        if start is not None:
            kwargs["ExclusiveStartTableName"] = start
        page = ddb.list_tables(**kwargs)
        pages += 1
        if limit is not None:
            assert len(page["TableNames"]) <= limit, (
                f"ListTables(Limit={limit}) returned {len(page['TableNames'])} names: "
                f"{page['TableNames']!r}"
            )
        names.extend(n for n in page["TableNames"] if n.startswith(prefix))
        start = page.get("LastEvaluatedTableName")
        if not start:
            return sorted(names), pages


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
