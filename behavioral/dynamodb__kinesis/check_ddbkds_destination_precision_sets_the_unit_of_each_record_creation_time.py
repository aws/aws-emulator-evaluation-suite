"""ddbkds-destination-precision-sets-the-unit-of-each-record-creation-time."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddbkds-destination-precision-sets-the-unit-of-each-record-creation-time"
GROUP = "streaming-destination-delivery"
SERVICES = ["dynamodb", "kinesis"]

_DELIVERY_DEADLINE_S = 180
#: Runner-to-AWS clock skew allowance; the units differ by 1000x, so this never blurs them.
_SKEW_S = 300


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two tables streaming to one stream, one enabled with the default precision and one with
    MICROSECOND, stamp their records' ApproximateCreationDateTime in epoch milliseconds and epoch
    microseconds respectively: a consumer must read the unit from the destination's configuration."""
    tok = ctx.unique_name("sim2real-ddbkds-")
    milli, micro = f"{tok}-milli", f"{tok}-micro"
    _make_table(ctx, milli)
    _make_table(ctx, micro)
    stream = f"{tok}-cdc"
    arn = _make_stream(ctx, stream)
    _wait_tables(ctx, [milli, micro])
    ddb = ctx.client("dynamodb")
    ddb.enable_kinesis_streaming_destination(TableName=milli, StreamArn=arn)
    ddb.enable_kinesis_streaming_destination(
        TableName=micro, StreamArn=arn,
        EnableKinesisStreamingConfiguration={"ApproximateCreationDateTimePrecision": "MICROSECOND"})
    _settle(ctx, milli, want={arn: "ACTIVE"})
    _settle(ctx, micro, want={arn: "ACTIVE"})

    shard = _Shard(ctx, stream)
    t0 = time.time()
    ddb.put_item(TableName=milli, Item={"id": {"S": "probe-ms"}})
    ddb.put_item(TableName=micro, Item={"id": {"S": "probe-us"}})
    t1 = time.time()

    got, low, high = _stamp(shard.record_for(milli, "probe-ms"), t0, t1, 1_000)
    assert low <= got <= high, (
        f"the default-precision record is stamped {got}, not epoch milliseconds in [{low}, {high}]")
    got, low, high = _stamp(shard.record_for(micro, "probe-us"), t0, t1, 1_000_000)
    assert low <= got <= high, (
        f"the MICROSECOND record is stamped {got}, not epoch microseconds in [{low}, {high}]")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


class _Shard:
    """A TRIM_HORIZON reader over a one-shard stream that accumulates every decoded record."""

    def __init__(self, ctx, stream: str) -> None:
        self._kin = ctx.client("kinesis")
        shards = self._kin.list_shards(StreamName=stream)["Shards"]
        assert len(shards) == 1, f"the one-shard stream lists {len(shards)} shards: {shards!r}"
        self._cursor = self._kin.get_shard_iterator(
            StreamName=stream, ShardId=shards[0]["ShardId"],
            ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        self.records: list[dict] = []

    def _read(self) -> list[dict]:
        page = self._kin.get_records(ShardIterator=self._cursor, Limit=100)
        self._cursor = page["NextShardIterator"]
        self.records.extend(json.loads(r["Data"]) for r in page["Records"])
        return list(self.records)

    def record_for(self, table: str, key: str) -> dict:
        """The one change record for item ``key`` of ``table``, polled to the delivery deadline."""
        def mine(rs):
            return [r for r in rs if r.get("tableName") == table
                    and r.get("dynamodb", {}).get("Keys") == {"id": {"S": key}}]
        found = mine(_poll(self._read, lambda rs: bool(mine(rs)), timeout_s=float(_DELIVERY_DEADLINE_S),
                           interval_s=2.0, description=f"the change record for {table}/{key}"))
        assert len({r.get("eventID") for r in found}) == 1, (
            f"one PutItem on {table}/{key} produced {len(found)} distinct events: {found!r}")
        return found[0]


def _stamp(rec: dict, t0: float, t1: float, per_second: int) -> tuple[int, int, int]:
    """(ApproximateCreationDateTime, low, high): the write's wall-clock bracket in ticks of
    ``per_second``, widened by a clock-skew allowance far below the 1000x step between units."""
    value = int(rec["dynamodb"]["ApproximateCreationDateTime"])
    return value, int((t0 - _SKEW_S) * per_second), int((t1 + _SKEW_S) * per_second)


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
