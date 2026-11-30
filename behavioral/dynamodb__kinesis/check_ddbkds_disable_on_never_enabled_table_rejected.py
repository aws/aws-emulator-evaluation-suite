"""ddbkds-disable-on-never-enabled-table-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddbkds-disable-on-never-enabled-table-rejected"
GROUP = "streaming-destination-rejections"
SERVICES = ["dynamodb", "kinesis"]


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisableKinesisStreamingDestination on a table that never streamed is refused with
    ValidationException and its exact message even while the same stream is ACTIVE on a sibling
    table, whose destination stays unaffected and settles to DISABLED once disabled itself."""
    tok = ctx.unique_name("sim2real-ddbkds-")
    never, wired = f"{tok}-never", f"{tok}-wired"
    _make_table(ctx, never)
    _make_table(ctx, wired)
    arn = _make_stream(ctx, f"{tok}-cdc")
    _wait_tables(ctx, [never, wired])
    ddb = ctx.client("dynamodb")

    ddb.enable_kinesis_streaming_destination(TableName=wired, StreamArn=arn)
    _settle(ctx, wired, want={arn: "ACTIVE"})

    code, message = _error(lambda: ddb.disable_kinesis_streaming_destination(
        TableName=never, StreamArn=arn))
    assert code == "ValidationException", (
        f"Disable on a never-enabled table must be refused with ValidationException, got {code!r}"
    )
    assert message == _NOT_ENABLED_MESSAGE, (
        f"expected message {_NOT_ENABLED_MESSAGE!r}, got {message!r}"
    )
    assert _destinations(ctx, never) == [], (
        f"the refused Disable must record nothing, got {_destinations(ctx, never)!r}"
    )
    assert _destination_status(ctx, wired, arn) == "ACTIVE", (
        f"the sibling table's ACTIVE destination on the same stream must be unaffected by a "
        f"Disable refused on a different table, got {_destinations(ctx, wired)!r}"
    )

    resp = ddb.disable_kinesis_streaming_destination(TableName=wired, StreamArn=arn)
    assert resp["DestinationStatus"] in ("DISABLING", "DISABLED"), (
        f"positive control: Disable on the ACTIVE destination must be accepted, got {resp!r}"
    )
    _settle(ctx, wired, want={arn: "DISABLED"})
    assert _destination_status(ctx, wired, arn) == "DISABLED", (
        f"the accepted Disable must settle to DISABLED at an independent read, "
        f"got {_destinations(ctx, wired)!r}"
    )


_STATUS_DEADLINE_S = 600
_SETTLED = ("ACTIVE", "DISABLED", "ENABLE_FAILED")
_NOT_ENABLED_MESSAGE = (
    "Table is not in a valid state to enable Kinesis Streaming Destination: "
    "KinesisStreamingDestination must be ACTIVE to perform DISABLE operation."
)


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises. RAISES when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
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


def _destination_status(ctx, table: str, arn: str, *, region: str | None = None) -> str | None:
    """The DestinationStatus of `arn` on `table`, or None if it is not in the destination list."""
    match = next((d for d in _destinations(ctx, table, region=region) if d["StreamArn"] == arn), None)
    return match["DestinationStatus"] if match else None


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
