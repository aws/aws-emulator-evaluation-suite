"""ddbkds-enable-without-precision-leaves-the-precision-key-absent."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddbkds-enable-without-precision-leaves-the-precision-key-absent"
GROUP = "streaming-destination-config"
SERVICES = ["dynamodb", "kinesis"]


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Enable naming no timestamp precision echoes an empty configuration and describes no precision.

    An Enable naming MILLISECOND (the documented default) echoes and describes it, so "never
    configured" stays distinct from "configured as the default".
    """
    tok = ctx.unique_name("sim2real-ddbkds-")
    bare, explicit = f"{tok}-bare", f"{tok}-explicit"
    _make_table(ctx, bare)
    _make_table(ctx, explicit)
    arn = _make_stream(ctx, f"{tok}-cdc")
    _wait_tables(ctx, [bare, explicit])
    ddb = ctx.client("dynamodb")

    resp = ddb.enable_kinesis_streaming_destination(TableName=bare, StreamArn=arn)
    assert resp.get("EnableKinesisStreamingConfiguration") == {}, (
        f"an Enable with no configuration must echo an empty configuration, got "
        f"{resp.get('EnableKinesisStreamingConfiguration')!r}"
    )
    resp = ddb.enable_kinesis_streaming_destination(
        TableName=explicit, StreamArn=arn,
        EnableKinesisStreamingConfiguration={"ApproximateCreationDateTimePrecision": "MILLISECOND"})
    assert resp.get("EnableKinesisStreamingConfiguration") == {
        "ApproximateCreationDateTimePrecision": "MILLISECOND"}, (
        f"an explicit MILLISECOND must be echoed, got "
        f"{resp.get('EnableKinesisStreamingConfiguration')!r}"
    )

    bare_dest = _settle(ctx, bare, want={arn: "ACTIVE"})[0]
    assert "ApproximateCreationDateTimePrecision" not in bare_dest, (
        f"the unconfigured destination must not describe a precision, got {bare_dest!r}"
    )
    explicit_dest = _settle(ctx, explicit, want={arn: "ACTIVE"})[0]
    assert explicit_dest.get("ApproximateCreationDateTimePrecision") == "MILLISECOND", (
        f"the explicitly configured destination must describe MILLISECOND, got {explicit_dest!r}"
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
    """The AWS error code fn() raises; RAISES when the call succeeds."""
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
    """Poll until every destination on `table` is settled (and, given `want`, the status map equals it).

    The describe is eventually consistent: it can still answer ACTIVE just after a Disable returns."""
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
