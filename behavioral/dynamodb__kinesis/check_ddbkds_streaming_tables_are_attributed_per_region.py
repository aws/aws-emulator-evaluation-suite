"""ddbkds-streaming-tables-are-attributed-per-region."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddbkds-streaming-tables-are-attributed-per-region"
GROUP = "streaming-destination-inventory"
SERVICES = ["dynamodb", "kinesis"]


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each region's derivation, and its raw table listing, name only that region's OWN resources:
    neither ever lists, derives or counts a table, stream or destination that lives in the other
    scenario region, in either direction.
    """
    tok = ctx.unique_name("sim2real-ddbkds-")
    regions = {"home": ctx.region, "peer": _peer_region(ctx)}
    made = {}
    for role, region in regions.items():
        made[role] = {"streaming": _make_table(ctx, f"{tok}-{role}-streaming", region=region),
                      "plain": _make_table(ctx, f"{tok}-{role}-plain", region=region)}
    for role, region in regions.items():
        made[role]["arn"] = _make_stream(ctx, f"{tok}-{role}-cdc", region=region)
        _wait_tables(ctx, [made[role]["streaming"], made[role]["plain"]], region=region)
        arn_region = made[role]["arn"].split(":")[3]
        assert arn_region == region, (
            f"the stream created through the {region} endpoint has ARN region {arn_region!r}"
        )
    for role, region in regions.items():
        ctx.client("dynamodb", region=region).enable_kinesis_streaming_destination(
            TableName=made[role]["streaming"], StreamArn=made[role]["arn"])
    for role, region in regions.items():
        _settle(ctx, made[role]["streaming"], region=region, want={made[role]["arn"]: "ACTIVE"})

    for role, region in regions.items():
        listed, _ = _tables_with_prefix(ctx, tok, region=region)
        own = sorted([made[role]["streaming"], made[role]["plain"]])
        assert listed == own, (
            f"ListTables in {region} returned {listed!r} under {tok!r}, expected exactly its own "
            f"{own!r} -- the other region's tables must not appear"
        )
        found = _derive_streaming(ctx, tok, region=region)
        want = {made[role]["streaming"]: [made[role]["arn"]]}
        assert found == want, (
            f"the derivation in {region} selected {found!r}, expected {want!r}"
        )

    union = {}
    for region in regions.values():
        union.update(_derive_streaming(ctx, tok, region=region))
    assert len(union) == 2, (
        f"the all-regions answer must name one streaming table per region, got {sorted(union)!r}"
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
    kin.create_stream(StreamName=name, ShardCount=1,
                       Tags={"sim2real": CHECK})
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

    The account may be shared with other concurrent runs, so the listing is restricted to this
    run's own token."""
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
    """The scenario's other allowed region, whichever the target is not.

    Region-pinned on purpose: the scenario's two allowed regions are fixed at us-east-1 and
    us-west-2, not account-dependent."""
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
