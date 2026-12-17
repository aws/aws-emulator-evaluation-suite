"""subscribe-to-shard-at-timestamp-without-timestamp-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-at-timestamp-without-timestamp-rejected"
GROUP = "enhanced-fan-out"
SERVICES = ["kinesis"]


def _absent_ok(undo):
    """Cleanup where only ResourceNotFoundException means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _until(probe, what: str, limit_s: float = 120.0):
    """Poll ``probe`` until it returns something truthy; raise quoting ``what`` and the last read."""
    stop = time.monotonic() + limit_s
    last = None
    while True:
        last = probe()
        if last:
            return last
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {limit_s}s; last read {last!r}")
        time.sleep(1.0)


def _code_and_message(call) -> tuple:
    """(code, message) of the refusal ``call`` raises; returning normally is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _status(kds, stream: str) -> str:
    return kds.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamStatus"
    ]


def _drop_stream(kds, stream: str) -> None:
    """DeleteStream (consumers included), then poll until the stream no longer describes."""
    kds.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
    stop = time.monotonic() + 50.0
    while time.monotonic() < stop:
        try:
            _status(kds, stream)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"stream {stream} still listed 50s after its deletion")


def _records_from(events, limit_s: float = 60.0) -> list:
    """(data, sequence number) pushed by an open subscription until at least one record arrives."""
    got: list = []
    stop = time.monotonic() + limit_s
    try:
        for event in events:
            body = event.get("SubscribeToShardEvent")
            assert body is not None, f"expected a SubscribeToShardEvent, got {sorted(event)!r}"
            got.extend((r["Data"], r["SequenceNumber"]) for r in body["Records"])
            if got or time.monotonic() > stop:
                return got
    except EventStreamError as exc:
        raise AssertionError(f"the subscription ended with {exc.response['Error']!r}") from exc
    finally:
        events.close()
    raise AssertionError("the subscription closed before pushing a record")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SubscribeToShard with StartingPosition AT_TIMESTAMP and no Timestamp is refused and opens no
    subscription; the same call carrying the record's arrival time then subscribes and pushes it.
    """
    kds = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-kds-nots-")
    kds.create_stream(
        StreamName=stream,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_absent_ok(lambda: _drop_stream(kds, stream)))
    _until(lambda: _status(kds, stream) == "ACTIVE", f"stream {stream} ACTIVE")
    stream_arn = kds.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    shard = kds.list_shards(StreamARN=stream_arn)["Shards"][0]["ShardId"]

    reader = ctx.unique_name("sim2real-nots-")
    consumer_arn = kds.register_stream_consumer(StreamARN=stream_arn, ConsumerName=reader)[
        "Consumer"
    ]["ConsumerARN"]
    ctx.on_cleanup(
        _absent_ok(lambda: kds.deregister_stream_consumer(ConsumerARN=consumer_arn))
    )
    _until(
        lambda: kds.describe_stream_consumer(ConsumerARN=consumer_arn)["ConsumerDescription"][
            "ConsumerStatus"
        ]
        == "ACTIVE",
        f"consumer {reader} ACTIVE",
    )

    body = b"arrival-time-anchor"
    seq = kds.put_record(StreamARN=stream_arn, Data=body, PartitionKey="pk")["SequenceNumber"]

    def _anchor():
        it = kds.get_shard_iterator(
            StreamARN=stream_arn, ShardId=shard, ShardIteratorType="AT_SEQUENCE_NUMBER",
            StartingSequenceNumber=seq,
        )["ShardIterator"]
        return kds.get_records(StreamARN=stream_arn, ShardIterator=it)["Records"]

    arrived = _until(_anchor, "the written record readable through GetRecords")[0]
    assert arrived["Data"] == body, f"GetRecords returned {arrived['Data']!r}, expected {body!r}"

    refusal = _code_and_message(
        lambda: kds.subscribe_to_shard(
            ConsumerARN=consumer_arn, ShardId=shard, StartingPosition={"Type": "AT_TIMESTAMP"}
        )
    )
    want = (
        "InvalidArgumentException",
        "Must specify timestampInMillis parameter for iterator of type AT_TIMESTAMP. "
        "Current request has no timestamp parameter.",
    )
    assert refusal == want, f"AT_TIMESTAMP with no Timestamp answered {refusal!r}, expected {want!r}"

    # Within 5 s of a successful subscription the same consumer and shard answer
    # ResourceInUseException, so an at-once success shows the refused call took no subscription.
    events = kds.subscribe_to_shard(
        ConsumerARN=consumer_arn,
        ShardId=shard,
        StartingPosition={"Type": "AT_TIMESTAMP", "Timestamp": arrived["ApproximateArrivalTimestamp"]},
    )["EventStream"]
    pushed = _records_from(events)
    assert pushed == [(body, seq)], (
        f"the AT_TIMESTAMP subscription pushed {pushed!r}, expected the one record written"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
