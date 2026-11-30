"""subscribe-to-shard-shard-id-outside-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-shard-id-outside-pattern-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_SHARD = "shardId-000000000000"
_BAD_SHARD = _SHARD + "#"  # one character outside [a-zA-Z0-9_.-], length still legal
_PAYLOAD = b"fan-out payload behind a refused subscription"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop(undo, *gone_codes):
    """Cleanup running ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _remove_stream(kinesis, name):
    """Delete the stream with its consumer; nothing else depends on it."""
    _drop(lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
          "ResourceNotFoundException")()


def _consumer_active(kinesis, consumer_arn, budget_s=120.0):
    """Poll DescribeStreamConsumer until the consumer is ACTIVE; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        status = kinesis.describe_stream_consumer(
            ConsumerARN=consumer_arn)["ConsumerDescription"]["ConsumerStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"consumer still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _first_records(response, budget_s=60.0):
    """Data of the records the first non-empty SubscribeToShardEvent carries; closes the stream."""
    stream = response["EventStream"]
    deadline = time.monotonic() + budget_s
    try:
        for event in stream:
            batch = event.get("SubscribeToShardEvent", {}).get("Records", [])
            if batch:
                return [r["Data"] for r in batch]
            if time.monotonic() > deadline:
                break
    finally:
        stream.close()
    raise AssertionError(f"no record arrived over the subscription within {budget_s:.0f}s")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """SubscribeToShard refuses a ShardId with a character outside [a-zA-Z0-9_.-] and holds no
    subscription, while the same call naming the real shard id delivers the record written first.
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-sts-pattern-")

    kinesis.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(lambda: _remove_stream(kinesis, name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    shards = [s["ShardId"] for s in kinesis.describe_stream(StreamName=name)["StreamDescription"]["Shards"]]
    assert shards == [_SHARD], f"a one-shard stream listed shards {shards!r}"

    consumer_name = ctx.unique_name("sim2real-sts-reader-")
    consumer_arn = kinesis.register_stream_consumer(
        StreamARN=stream_arn, ConsumerName=consumer_name)["Consumer"]["ConsumerARN"]
    ctx.on_cleanup(_drop(lambda: kinesis.deregister_stream_consumer(ConsumerARN=consumer_arn),
                         "ResourceNotFoundException"))
    _consumer_active(kinesis, consumer_arn)
    kinesis.put_record(StreamName=name, Data=_PAYLOAD, PartitionKey="pk")

    start = {"Type": "TRIM_HORIZON"}
    got = _refusal(lambda: kinesis.subscribe_to_shard(
        ConsumerARN=consumer_arn, ShardId=_BAD_SHARD, StartingPosition=start))
    want = ("ValidationException",
            f"1 validation error detected: Value '{_BAD_SHARD}' at 'shardId' failed to satisfy "
            "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+")
    assert got == want, f"refusal of ShardId {_BAD_SHARD!r}: expected {want!r}, got {got!r}"

    # The legal neighbour: the refused call left no subscription that would answer ResourceInUse.
    delivered = _first_records(kinesis.subscribe_to_shard(
        ConsumerARN=consumer_arn, ShardId=_SHARD, StartingPosition=start))
    assert delivered == [_PAYLOAD], f"the subscription delivered {delivered!r}, not [{_PAYLOAD!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
