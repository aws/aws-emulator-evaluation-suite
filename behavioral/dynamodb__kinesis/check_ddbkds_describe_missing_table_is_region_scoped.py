"""ddbkds-describe-missing-table-is-region-scoped."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddbkds-describe-missing-table-is-region-scoped"
GROUP = "streaming-destination-rejections"
SERVICES = ["dynamodb", "kinesis"]


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeKinesisStreamingDestination is scoped to the calling region's own table namespace: a
    table name that is real and ACTIVE in the peer region still answers ResourceNotFoundException
    here, naming this region's missing copy rather than the other region's state."""
    tok = ctx.unique_name("sim2real-ddbkds-")
    home_region = ctx.region
    peer_region = _peer_region(ctx)

    real = _make_table(ctx, f"{tok}-real")
    _wait_tables(ctx, [real])
    ddb = ctx.client("dynamodb")
    resp = ddb.describe_kinesis_streaming_destination(TableName=real)
    assert (resp["TableName"], resp["KinesisDataStreamDestinations"]) == (real, []), (
        f"positive control: the real table must describe its name and an empty list, got {resp!r}"
    )

    twin = _make_table(ctx, f"{tok}-twin", region=peer_region)
    _wait_tables(ctx, [twin], region=peer_region)

    result = _error(lambda: ddb.describe_kinesis_streaming_destination(TableName=twin))
    expected = (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {twin} not found",
    )
    assert result == expected, (
        f"describing {twin!r} (real only in {peer_region!r}) from {home_region!r} must be refused "
        f"as missing here, got {result!r}"
    )

    peer_resp = ctx.client("dynamodb", region=peer_region).describe_kinesis_streaming_destination(
        TableName=twin
    )
    assert (peer_resp["TableName"], peer_resp["KinesisDataStreamDestinations"]) == (twin, []), (
        f"the identical call against its own region {peer_region!r} must still succeed, "
        f"got {peer_resp!r}"
    )


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"real AWS refuses this call, but it succeeded and returned {result!r}")


# ===== plumbing =====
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
    """The AWS error code fn() raises. RAISES when the call succeeds: a falsy sentinel would hide
    that real AWS refuses this call."""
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
    kin.create_stream(StreamName=name, ShardCount=1)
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
    """Every table name under `prefix` (this run's own token), following LastEvaluatedTableName.
    Returns (names, pages)."""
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
