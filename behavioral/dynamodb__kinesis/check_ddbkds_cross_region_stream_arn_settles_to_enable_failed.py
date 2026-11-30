"""ddbkds-cross-region-stream-arn-settles-to-enable-failed."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddbkds-cross-region-stream-arn-settles-to-enable-failed"
GROUP = "streaming-destination-inventory"
SERVICES = ["dynamodb", "kinesis"]


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A table cannot stream to a Kinesis stream in ANOTHER region: the enable is accepted, the
    destination settles to ENABLE_FAILED, and the table stays out of both regions' inventories until
    it is re-enabled on a same-region stream.
    """
    tok = ctx.unique_name("sim2real-ddbkds-")
    peer = _peer_region(ctx)
    table = _make_table(ctx, f"{tok}-table")
    peer_arn = _make_stream(ctx, f"{tok}-peer-cdc", region=peer)
    home_arn = _make_stream(ctx, f"{tok}-home-cdc")
    _wait_tables(ctx, [table])
    assert peer_arn.split(":")[3] == peer, f"the peer stream ARN is {peer_arn!r}"

    ddb = ctx.client("dynamodb")
    resp = ddb.enable_kinesis_streaming_destination(TableName=table, StreamArn=peer_arn)
    assert resp["DestinationStatus"] == "ENABLING", (
        f"real AWS accepts a peer-region stream ARN at enable time; got {resp!r}"
    )
    failed = _settle(ctx, table, want={peer_arn: "ENABLE_FAILED"})
    assert failed[0].get("DestinationStatusDescription"), (
        f"the failed destination must carry a DestinationStatusDescription, got {failed!r}"
    )
    for region in (ctx.region, peer):
        found = _derive_streaming(ctx, tok, region=region)
        assert found == {}, (
            f"a table whose destination is ENABLE_FAILED must not be selected in {region}, got "
            f"{found!r}"
        )

    ddb.enable_kinesis_streaming_destination(TableName=table, StreamArn=home_arn)
    _settle(ctx, table, want={home_arn: "ACTIVE", peer_arn: "ENABLE_FAILED"})
    found = _derive_streaming(ctx, tok)
    assert found == {table: [home_arn]}, (
        f"re-enabled on the same-region stream, the derivation selected {found!r}, expected "
        f"{ {table: [home_arn]}!r}"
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


def _peer_region(ctx) -> str:
    """The scenario's other allowed region (us-east-1 / us-west-2), whichever the target is not."""
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
