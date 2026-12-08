"""disable-kinesis-destination-on-deleted-table-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-kinesis-destination-on-deleted-table-rejected"
GROUP = "kinesis-destination"
SERVICES = ["dynamodb"]

_KEY = [{"AttributeName": "pk", "KeyType": "HASH"}]
_ATTRS = [{"AttributeName": "pk", "AttributeType": "S"}]


def _guarded(undo, *gone: str):
    """Cleanup that re-raises any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple:
    """(code, message, http status) of the refusal ``fn`` meets; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _masked(refusal: tuple, name: str) -> tuple:
    """The refusal with ``name`` in its message replaced by ``<table>``."""
    code, message, status = refusal
    return code, (message or "").replace(name, "<table>"), status


def _until(ctx, read, done, what: str, floor_s: float = 30.0):
    """Poll ``read()`` every 2 s until ``done(value)``, within the check's remaining time."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 90.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)


def _destinations(ddb, table: str) -> list:
    return ddb.describe_kinesis_streaming_destination(TableName=table)["KinesisDataStreamDestinations"]


def _status_for(ddb, table: str, stream_arn: str):
    rows = [d for d in _destinations(ddb, table) if d["StreamArn"] == stream_arn]
    return rows[0]["DestinationStatus"] if rows else None


def _make_table(ctx, ddb, name: str) -> None:
    ddb.create_table(TableName=name, KeySchema=_KEY, AttributeDefinitions=_ATTRS,
                     BillingMode="PAY_PER_REQUEST", Tags=[{"Key": "sim2real", "Value": CHECK}])

    def drop() -> None:
        _guarded(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    ctx.on_cleanup(drop)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Disabling a Kinesis destination on a table that was deleted is a ResourceNotFoundException
    naming the table, while the same call on a live twin streaming to that stream succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DisableKinesisStreamingDestination.html
    """
    ddb = ctx.client("dynamodb")
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-ddb-kdsdis-")
    doomed = ctx.unique_name("sim2real-ddb-kdsdis-gone-")
    twin = ctx.unique_name("sim2real-ddb-kdsdis-live-")

    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(_guarded(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    summary = _until(ctx, lambda: kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"], lambda s: s["StreamStatus"] == "ACTIVE", "the stream")
    stream_arn = summary["StreamARN"]
    assert stream_arn == f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{stream}", (
        f"the stream ARN is not this account's stream ARN for its name: {stream_arn!r}")

    for name in (doomed, twin):
        _make_table(ctx, ddb, name)
    for name in (doomed, twin):
        ddb.get_waiter("table_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 120})
        ddb.enable_kinesis_streaming_destination(TableName=name, StreamArn=stream_arn)
    for name in (doomed, twin):
        settled = _until(ctx, lambda n=name: _status_for(ddb, n, stream_arn),
                         lambda s: s in ("ACTIVE", "ENABLE_FAILED"), f"the destination of {name}")
        assert settled == "ACTIVE", f"enabling the stream on a table settled at {settled!r}"

    ddb.delete_table(TableName=doomed)
    ddb.get_waiter("table_not_exists").wait(TableName=doomed,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    got = _rejection(lambda: ddb.disable_kinesis_streaming_destination(
        TableName=doomed, StreamArn=stream_arn))
    # The message is graded by its template, with this run's table name masked.
    want = ("ResourceNotFoundException", "Requested resource not found: Table: <table> not found", 400)
    assert _masked(got, doomed) == want, (
        f"disabling on the deleted table gave {got!r}, expected {want!r}")

    described = _rejection(lambda: _destinations(ddb, doomed))
    assert _masked(described, doomed) == want, (
        f"describing the deleted table's destinations gave {described!r}")

    after = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert after["StreamStatus"] == "ACTIVE", (
        f"the refused disable left the stream in status {after['StreamStatus']!r}")

    # Twin control: the identical call on the live table streaming to the same stream succeeds.
    done = ddb.disable_kinesis_streaming_destination(TableName=twin, StreamArn=stream_arn)
    assert (done["TableName"], done["StreamArn"]) == (twin, stream_arn), (
        f"the twin's disable answered for {done['TableName']!r} and another stream")
    assert done["DestinationStatus"] in ("DISABLING", "DISABLED"), (
        f"the twin's disable reported {done['DestinationStatus']!r}")
    final = _until(ctx, lambda: _status_for(ddb, twin, stream_arn),
                   lambda s: s == "DISABLED", "the twin's disable")
    assert final == "DISABLED", f"the twin's destination ended {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
