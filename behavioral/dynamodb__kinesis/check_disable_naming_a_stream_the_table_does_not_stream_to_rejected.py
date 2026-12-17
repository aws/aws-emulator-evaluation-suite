"""disable-naming-a-stream-the-table-does-not-stream-to-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-naming-a-stream-the-table-does-not-stream-to-rejected"
GROUP = "delivery"
SERVICES = ["dynamodb", "kinesis"]

_TAG = "disable-naming-a-stream-the-table-does-not-stream-to"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name!r} still present 90 s after DeleteStream")


def _delete_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone, so the stream it writes to outlives it."""
    ddb.delete_table(TableName=name)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {name!r} still present 180 s after DeleteTable")


def _until(read, ok, what: str, budget_s: float):
    """Poll ``read()`` until ``ok(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s} s; last read {value!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _destinations(ddb, table: str) -> dict[str, str]:
    rows = ddb.describe_kinesis_streaming_destination(TableName=table)[
        "KinesisDataStreamDestinations"]
    return {d["StreamArn"]: d["DestinationStatus"] for d in rows}


def _create_stream(ctx, kinesis) -> str:
    name = ctx.unique_name("sim2real-xsvc-ddbd-")
    kinesis.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": _TAG})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, name), "ResourceNotFoundException"))
    return _until(lambda: kinesis.describe_stream_summary(StreamName=name)[
        "StreamDescriptionSummary"], lambda s: s["StreamStatus"] == "ACTIVE",
        f"stream {name} ACTIVE", 180)["StreamARN"]


def _keys_in(records: list[dict]) -> list[str]:
    """The table key each change record carries, in shard order."""
    return [json.loads(r["Data"])["dynamodb"]["Keys"]["pk"]["S"] for r in records]


def _read_open_shard(kinesis, arn: str, shard_id: str) -> list[dict]:
    """The records an open shard holds now: follow its iterator until an empty batch at the tip."""
    iterator = kinesis.get_shard_iterator(StreamARN=arn, ShardId=shard_id,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    records: list[dict] = []
    for _ in range(30):
        out = kinesis.get_records(StreamARN=arn, ShardIterator=iterator)
        records.extend(out["Records"])
        if not out["Records"] and out.get("MillisBehindLatest") == 0:
            return records
        iterator = out["NextShardIterator"]
        time.sleep(0.5)
    raise AssertionError(f"shard {shard_id!r} never reached its tip; {len(records)} so far")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DisableKinesisStreamingDestination naming a stream the table does not stream to is refused
    and leaves the real destination ACTIVE and delivering; disabling the real one succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/kds.html
    """
    kinesis = ctx.client("kinesis")
    ddb = ctx.client("dynamodb")

    wired = _create_stream(ctx, kinesis)
    other = _create_stream(ctx, kinesis)

    table = ctx.unique_name("sim2real-xsvc-ddbd-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": _TAG}])
    ctx.on_cleanup(_teardown(lambda: _delete_table(ddb, table), "ResourceNotFoundException"))
    _until(lambda: ddb.describe_table(TableName=table)["Table"]["TableStatus"],
           lambda s: s == "ACTIVE", "table ACTIVE", 180)

    ddb.enable_kinesis_streaming_destination(TableName=table, StreamArn=wired)
    _until(lambda: _destinations(ddb, table), lambda d: d == {wired: "ACTIVE"},
           "streaming destination ACTIVE", 300)

    refused = _refusal(lambda: ddb.disable_kinesis_streaming_destination(
        TableName=table, StreamArn=other))
    assert refused == (
        "ValidationException",
        "Table is not in a valid state to enable Kinesis Streaming Destination: "
        "KinesisStreamingDestination must be ACTIVE to perform DISABLE operation.",
    ), f"disabling a stream the table does not stream to gave {refused!r}"
    kept = _destinations(ddb, table)
    assert kept == {wired: "ACTIVE"}, f"after the refusal the table's destinations are {kept!r}"

    ddb.put_item(TableName=table, Item={"pk": {"S": "after-refusal"}})
    wired_shard = kinesis.list_shards(StreamARN=wired)["Shards"][0]["ShardId"]
    delivered = _until(lambda: _keys_in(_read_open_shard(kinesis, wired, wired_shard)),
                       lambda keys: "after-refusal" in keys,
                       "the change made after the refusal, in the real destination", 120)
    assert set(delivered) == {"after-refusal"}, f"the real destination holds {delivered!r}"
    other_shard = kinesis.list_shards(StreamARN=other)["Shards"][0]["ShardId"]
    stray = _read_open_shard(kinesis, other, other_shard)
    assert stray == [], f"the stream the table never streamed to holds {len(stray)} record(s)"

    ddb.disable_kinesis_streaming_destination(TableName=table, StreamArn=wired)
    _until(lambda: _destinations(ddb, table), lambda d: d == {wired: "DISABLED"},
           "the real destination DISABLED", 300)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
