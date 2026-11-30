"""ddbkds-same-named-tables-in-two-regions-stream-only-where-enabled."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddbkds-same-named-tables-in-two-regions-stream-only-where-enabled"
GROUP = "streaming-destination-inventory"
SERVICES = ["dynamodb", "kinesis"]

# region-pinned: the scenario's two allowed Regions; the claim is that one table name in both of
# them keys two independent tables, so the Regions are named, not derived from the target.
_HOME = "us-east-1"
_PEER = "us-west-2"


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One table name in two Regions holds two tables; streaming enabled on one never shows on the
    other, so the all-Regions answer keyed by (Region, name) holds exactly one entry.
    """
    tok = ctx.unique_name("sim2real-ddbkds-")
    name = f"{tok}-same"
    for region in (_HOME, _PEER):
        _make_table(ctx, name, region=region)
    stream_arn = _make_stream(ctx, f"{tok}-cdc", region=_HOME)
    assert stream_arn.split(":")[3] == _HOME, (
        f"the stream created through the home endpoint has ARN {stream_arn!r}"
    )

    table_arns = {region: _wait_table(ctx, name, region=region) for region in (_HOME, _PEER)}
    for region, arn in table_arns.items():
        assert arn == f"arn:aws:dynamodb:{region}:{ctx.account}:table/{name}", (
            f"DescribeTable({name!r}) through the {region} endpoint returned TableArn {arn!r}"
        )

    enabled = ctx.client("dynamodb", region=_HOME).enable_kinesis_streaming_destination(
        TableName=name, StreamArn=stream_arn)
    assert (enabled["TableName"], enabled["StreamArn"]) == (name, stream_arn), (
        f"EnableKinesisStreamingDestination echoed {enabled!r}"
    )
    _settle(ctx, name, region=_HOME, want={stream_arn: "ACTIVE"})

    # The home destination is settled ACTIVE before this read, so a store keyed by name alone
    # already shows it here.
    peer = ctx.client("dynamodb", region=_PEER).describe_kinesis_streaming_destination(
        TableName=name)
    assert peer["TableName"] == name, f"the peer read answered for {peer['TableName']!r}"
    assert peer["KinesisDataStreamDestinations"] == [], (
        f"the same-named table in the peer Region, never enabled, lists destinations "
        f"{peer['KinesisDataStreamDestinations']!r}; a destination is keyed by table ARN, not name"
    )

    derived = {region: _derive_streaming(ctx, tok, region=region) for region in (_HOME, _PEER)}
    assert derived == {_HOME: {name: [stream_arn]}, _PEER: {}}, (
        f"the per-Region derivation selected {derived!r}; only the home table streams"
    )
    union = {(region, table): arns for region, found in derived.items()
             for table, arns in found.items()}
    assert union == {(_HOME, name): [stream_arn]}, (
        f"the all-Regions answer keyed by (Region, name) is {union!r}"
    )


_SETTLED = ("ACTIVE", "DISABLED", "ENABLE_FAILED")


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, probe, predicate, *, cap_s: float, interval_s: float = 3.0, what: str):
    """Poll probe() until predicate(result) holds; raises on timeout, never returns stale data."""
    timeout_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            left = ctx.time_left()
            if left is not None and left <= 6.0:
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not met within {timeout_s:.0f}s. Last result: {last!r}")
        time.sleep(interval_s)


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means gone."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_table(ctx, name: str, *, region: str) -> None:
    """A minimal on-demand table, its delete registered straight after the create."""
    ddb = ctx.client("dynamodb", region=region)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ctx, name, region=region))


def _drop_table(ctx, name: str, *, region: str, cap_s: float = 180.0) -> None:
    """Delete the table once it can be deleted: a CREATING table refuses DeleteTable.

    A teardown runs after the check's budget, so its deadline is its own.
    """
    ddb = ctx.client("dynamodb", region=region)
    deadline = time.monotonic() + cap_s
    while (status := _status(ddb, name)) not in (None, "ACTIVE", "DELETING"):
        if time.monotonic() >= deadline:
            raise RuntimeError(f"table {name} in {region} is still {status!r} after {cap_s:.0f}s")
        time.sleep(3.0)
    if status == "ACTIVE":
        _teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()


def _status(ddb, name: str) -> str | None:
    try:
        return ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait_table(ctx, name: str, *, region: str) -> str:
    """Poll the table to ACTIVE; returns its TableArn."""
    ddb = ctx.client("dynamodb", region=region)
    table = _poll(ctx, lambda: ddb.describe_table(TableName=name)["Table"],
                  lambda t: t["TableStatus"] == "ACTIVE", cap_s=180.0,
                  what=f"table {name} ACTIVE in {region}")
    return table["TableArn"]


def _make_stream(ctx, name: str, *, region: str) -> str:
    """A one-shard Kinesis data stream, deleted at teardown. Returns its ARN once ACTIVE."""
    kin = ctx.client("kinesis", region=region)
    kin.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: ctx.client("kinesis", region=region).delete_stream(
            StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    summary = _poll(
        ctx, lambda: kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", cap_s=180.0, what=f"stream {name} ACTIVE")
    return summary["StreamARN"]


def _destinations(ctx, table: str, *, region: str) -> list:
    return ctx.client("dynamodb", region=region).describe_kinesis_streaming_destination(
        TableName=table)["KinesisDataStreamDestinations"]


def _settle(ctx, table: str, *, region: str, want: dict) -> list:
    """Poll until the {StreamArn: status} map on `table` equals `want`, every status settled.

    DescribeKinesisStreamingDestination is eventually consistent, so the first read after a
    transition is never the one asserted.
    """
    def ok(dests):
        return (all(d["DestinationStatus"] in _SETTLED for d in dests)
                and {d["StreamArn"]: d["DestinationStatus"] for d in dests} == want)
    return _poll(ctx, lambda: _destinations(ctx, table, region=region), ok, cap_s=240.0,
                 interval_s=5.0, what=f"the streaming destinations on {table} settle to {want!r}")


def _tables_with_prefix(ctx, prefix: str, *, region: str) -> list[str]:
    """Every table name under this run's own `prefix`, following LastEvaluatedTableName."""
    ddb = ctx.client("dynamodb", region=region)
    names, kwargs = [], {}
    while True:
        page = ddb.list_tables(**kwargs)
        names.extend(n for n in page["TableNames"] if n.startswith(prefix))
        if not page.get("LastEvaluatedTableName"):
            return sorted(names)
        kwargs["ExclusiveStartTableName"] = page["LastEvaluatedTableName"]


def _derive_streaming(ctx, prefix: str, *, region: str) -> dict:
    """The task's derivation in one Region: a table is kept iff a destination is ACTIVE."""
    found = {}
    for name in _tables_with_prefix(ctx, prefix, region=region):
        active = sorted(d["StreamArn"] for d in _destinations(ctx, name, region=region)
                        if d["DestinationStatus"] == "ACTIVE")
        if active:
            found[name] = active
    return found


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
