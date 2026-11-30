"""ddbkds-cli-active-filter-query-matches-the-sdk-derivation."""

from __future__ import annotations

import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ddbkds-cli-active-filter-query-matches-the-sdk-derivation"
GROUP = "streaming-destination-inventory"
SERVICES = ["dynamodb", "kinesis"]


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CLI's own --query derivation over list-tables and describe-kinesis-streaming-destination
    selects the same table and stream ARN as the SDK's derivation from the identical response, so a
    field-name or nesting mismatch a lenient SDK caller tolerates cannot pass the CLI's JMESPath too.
    """
    require_tools("aws")
    tok = ctx.unique_name("sim2real-ddbkds-")
    streaming, plain = f"{tok}-streaming", f"{tok}-plain"
    _make_table(ctx, streaming)
    _make_table(ctx, plain)
    arn = _make_stream(ctx, f"{tok}-cdc")
    _wait_tables(ctx, [streaming, plain])
    ctx.client("dynamodb").enable_kinesis_streaming_destination(TableName=streaming, StreamArn=arn)
    _settle(ctx, streaming, want={arn: "ACTIVE"})

    listed = _cli(ctx, "list-tables", "--query", "TableNames[]", "--output", "text").split()
    mine = sorted(n for n in listed if n.startswith(tok))
    assert mine == sorted([streaming, plain]), (
        f"`aws dynamodb list-tables` returned {mine!r} under {tok!r}, expected both tables"
    )
    cli_found = {}
    for name in mine:
        out = _cli(ctx, "describe-kinesis-streaming-destination", "--table-name", name, "--query",
                   "KinesisDataStreamDestinations[?DestinationStatus=='ACTIVE'].StreamArn",
                   "--output", "text").split()
        if out:
            cli_found[name] = sorted(out)
    assert cli_found == {streaming: [arn]}, (
        f"the CLI derivation selected {cli_found!r}, expected { {streaming: [arn]}!r}"
    )
    sdk_found = _derive_streaming(ctx, tok)
    assert cli_found == sdk_found, f"CLI {cli_found!r} and SDK {sdk_found!r} derivations disagree"


def _cli(ctx, *args: str) -> str:
    import subprocess

    proc = subprocess.run(["aws", "dynamodb", *args, "--region", ctx.region],
                          env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, (
        f"`aws dynamodb {' '.join(args)}` exited {proc.returncode}: {proc.stderr.strip()!r}"
    )
    return proc.stdout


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
