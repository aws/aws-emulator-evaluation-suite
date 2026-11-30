"""ddbkds-malformed-stream-arn-settles-to-enable-failed."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddbkds-malformed-stream-arn-settles-to-enable-failed"
GROUP = "streaming-destination-inventory"
SERVICES = ["dynamodb", "kinesis"]

#: Long enough to clear the model's 37-character StreamArn floor, which botocore enforces client-side,
#: and not an ARN at all.
_NOT_AN_ARN = "this-is-not-an-arn-but-clears-the-length-floor"


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A StreamArn that is not an ARN at all is still accepted by Enable, and settles to
    ENABLE_FAILED rather than being refused synchronously; a control table on a real stream in the
    same run reaches ACTIVE.
    """
    tok = ctx.unique_name("sim2real-ddbkds-")
    broken, control = f"{tok}-broken", f"{tok}-control"
    _make_table(ctx, broken)
    _make_table(ctx, control)
    arn = _make_stream(ctx, f"{tok}-cdc")
    _wait_tables(ctx, [broken, control])

    ddb = ctx.client("dynamodb")
    resp = ddb.enable_kinesis_streaming_destination(TableName=broken, StreamArn=_NOT_AN_ARN)
    assert (resp["StreamArn"], resp["DestinationStatus"]) == (_NOT_AN_ARN, "ENABLING"), (
        f"real AWS accepts a non-ARN StreamArn and echoes it; got {resp!r}"
    )
    ddb.enable_kinesis_streaming_destination(TableName=control, StreamArn=arn)
    failed = _settle(ctx, broken, want={_NOT_AN_ARN: "ENABLE_FAILED"})
    _settle(ctx, control, want={arn: "ACTIVE"})
    assert failed[0].get("DestinationStatusDescription"), (
        f"the failed destination must carry a DestinationStatusDescription, got {failed!r}"
    )
    found = _derive_streaming(ctx, tok)
    assert found == {control: [arn]}, (
        f"the derivation selected {found!r}, expected only the control { {control: [arn]}!r}"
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

    The account can be shared over time, so the derivation is restricted to this run's own
    token."""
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
    """List the tables under `prefix` in one region, describe each one's Kinesis streaming
    destinations, and keep a table iff at least one destination is ACTIVE. Returns {table: [arn, ...]}."""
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
