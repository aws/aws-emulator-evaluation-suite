"""ddbkds-enable-failed-destination-is-excluded-by-the-active-filter."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddbkds-enable-failed-destination-is-excluded-by-the-active-filter"
GROUP = "streaming-destination-inventory"
SERVICES = ["dynamodb", "kinesis"]


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A destination pointed at a stream that does not exist is accepted, then settles to
    ENABLE_FAILED and is excluded from the ACTIVE-destination derivation; re-enabling the same
    table on a real stream makes it ACTIVE and selected, with the failed entry still listed.
    """
    tok = ctx.unique_name("sim2real-ddbkds-")
    broken, control = f"{tok}-broken", f"{tok}-control"
    _make_table(ctx, broken)
    _make_table(ctx, control)
    arn = _make_stream(ctx, f"{tok}-cdc")
    _wait_tables(ctx, [broken, control])
    missing = arn.rsplit("/", 1)[0] + f"/{tok}-absent"

    ddb = ctx.client("dynamodb")
    resp = ddb.enable_kinesis_streaming_destination(TableName=broken, StreamArn=missing)
    assert resp["DestinationStatus"] == "ENABLING", (
        f"a well-formed ARN naming no stream is accepted at enable time on real AWS; got {resp!r}"
    )
    ddb.enable_kinesis_streaming_destination(TableName=control, StreamArn=arn)
    failed = _settle(ctx, broken, want={missing: "ENABLE_FAILED"})
    _settle(ctx, control, want={arn: "ACTIVE"})
    assert failed[0].get("DestinationStatusDescription"), (
        f"an ENABLE_FAILED destination must carry a DestinationStatusDescription, got {failed!r}"
    )

    found = _derive_streaming(ctx, tok)
    assert found == {control: [arn]}, (
        f"the derivation selected {found!r}; the ENABLE_FAILED table must be excluded and the "
        f"control selected, expected { {control: [arn]}!r}"
    )

    # Repair the one broken thing: ENABLE_FAILED is a state Enable may be retried from.
    ddb.enable_kinesis_streaming_destination(TableName=broken, StreamArn=arn)
    repaired = _settle(ctx, broken, want={arn: "ACTIVE", missing: "ENABLE_FAILED"})
    assert len(repaired) == 2, f"the repaired table lists {repaired!r}, expected both entries"
    found = _derive_streaming(ctx, tok)
    assert found == {broken: [arn], control: [arn]}, (
        f"after the repair the derivation selected {found!r}, expected both tables on {arn!r}"
    )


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


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"the call succeeded; real AWS rejects it. It returned {result!r}")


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

    Restricted to this run's own prefix so tables from other runs in the account are ignored."""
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


def _derive_streaming(ctx, prefix: str, *, region: str | None = None) -> dict:
    """The task's derivation, in one region: list the tables, describe each one's Kinesis streaming
    destinations, keep a table iff at least one destination is ACTIVE. Returns {table: [arn, ...]}."""
    names, _ = _tables_with_prefix(ctx, prefix, region=region)
    found = {}
    for name in names:
        active = sorted(d["StreamArn"] for d in _destinations(ctx, name, region=region)
                        if d["DestinationStatus"] == "ACTIVE")
        if active:
            found[name] = active
    return found


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
