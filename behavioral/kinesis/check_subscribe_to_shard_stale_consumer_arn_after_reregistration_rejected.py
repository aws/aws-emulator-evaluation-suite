"""subscribe-to-shard-stale-consumer-arn-after-reregistration-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-stale-consumer-arn-after-reregistration-rejected"
GROUP = "enhanced-fan-out"
SERVICES = ["kinesis"]

_PAYLOAD = b"fan-out-after-reregistration"


def _ignore_missing(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60.0))


def _until(ctx, read, ok, what: str, cap: float = 120.0):
    """read() until ok(result) holds; raises naming ``what`` and the last result on timeout."""
    budget = _budget(ctx, cap)
    deadline = time.monotonic() + budget
    while True:
        result = read()
        if ok(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget:.0f}s; last read {result!r}")
        time.sleep(2)

def _when_addressable(fn, attempts: int = 15):
    """fn()'s answer; a stream just reported ACTIVE can still answer not-found for a while."""
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts:
                raise
        time.sleep(2)
    raise AssertionError(f"the stream was not addressable after {attempts} attempts")


def _consumer_status(kinesis, consumer_arn: str):
    """The consumer's status, or None once DescribeStreamConsumer no longer finds it."""
    try:
        found = kinesis.describe_stream_consumer(ConsumerARN=consumer_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return found["ConsumerDescription"]["ConsumerStatus"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a call that must be refused; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    events = answer.get("EventStream")
    if events is not None:
        events.close()
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _payloads_from_subscription(kinesis, consumer_arn: str, shard_id: str, want: bytes) -> set:
    """Record data pushed to the consumer from TRIM_HORIZON, read until ``want`` arrives."""
    answer = kinesis.subscribe_to_shard(
        ConsumerARN=consumer_arn, ShardId=shard_id, StartingPosition={"Type": "TRIM_HORIZON"}
    )
    events = answer["EventStream"]
    seen: set = set()
    try:
        for count, event in enumerate(events):
            pushed = event.get("SubscribeToShardEvent")
            assert pushed is not None, f"the subscription pushed an unexpected event: {event!r}"
            seen.update(r["Data"] for r in pushed["Records"])
            if want in seen or count >= 20:
                break
    finally:
        events.close()
    return seen


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A consumer registered again under its old name gets a new ARN that SubscribeToShard serves,
    while the earlier registration's ARN is refused with ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_SubscribeToShard.html
    """
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-kin-rereg-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_ignore_missing(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)))
    summary = _until(
        ctx,
        lambda: kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE",
        "the stream becoming ACTIVE",
        cap=180.0,
    )
    stream_arn = summary["StreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}",
        stream_arn,
    ), f"DescribeStreamSummary answered a StreamARN of unexpected form: {stream_arn!r}"
    shard_id = _when_addressable(lambda: kinesis.list_shards(StreamName=stream))["Shards"][0]["ShardId"]
    assert re.fullmatch(r"shardId-\d{12}", shard_id), f"ListShards answered ShardId {shard_id!r}"

    consumer = ctx.unique_name("sim2real-kin-efo-")
    arn_shape = re.compile(re.escape(f"{stream_arn}/consumer/{consumer}:") + r"(\d+)")

    first = _when_addressable(lambda: kinesis.register_stream_consumer(StreamARN=stream_arn, ConsumerName=consumer))
    old_arn = first["Consumer"]["ConsumerARN"]
    ctx.on_cleanup(_ignore_missing(
        lambda a=old_arn: kinesis.deregister_stream_consumer(StreamARN=stream_arn, ConsumerARN=a)))
    old_match = arn_shape.fullmatch(old_arn)
    assert old_match, f"the first registration answered ConsumerARN of shape {old_arn!r}"
    _until(ctx, lambda: _consumer_status(kinesis, old_arn), lambda s: s == "ACTIVE",
           "the first registration becoming ACTIVE")

    kinesis.deregister_stream_consumer(StreamARN=stream_arn, ConsumerARN=old_arn)
    _until(ctx, lambda: _consumer_status(kinesis, old_arn), lambda s: s is None,
           "the first registration disappearing")

    second = kinesis.register_stream_consumer(StreamARN=stream_arn, ConsumerName=consumer)
    new_arn = second["Consumer"]["ConsumerARN"]
    ctx.on_cleanup(_ignore_missing(
        lambda a=new_arn: kinesis.deregister_stream_consumer(StreamARN=stream_arn, ConsumerARN=a)))
    assert arn_shape.fullmatch(new_arn), f"the second registration answered {new_arn!r}"
    assert new_arn != old_arn, "registering the name again reused the deregistered consumer's ARN"
    _until(ctx, lambda: _consumer_status(kinesis, new_arn), lambda s: s == "ACTIVE",
           "the second registration becoming ACTIVE")

    _when_addressable(
        lambda: kinesis.put_record(StreamName=stream, Data=_PAYLOAD, PartitionKey="fan-out-key"))
    delivered = _payloads_from_subscription(kinesis, new_arn, shard_id, _PAYLOAD)
    assert _PAYLOAD in delivered, (
        f"the current registration's subscription pushed {sorted(delivered)!r}, not {_PAYLOAD!r}"
    )

    code, message = _refusal(lambda: kinesis.subscribe_to_shard(
        ConsumerARN=old_arn, ShardId=shard_id, StartingPosition={"Type": "TRIM_HORIZON"}))
    expected = (
        f"Consumer {consumer} with creation timestamp {old_match.group(1)} under stream: "
        f"{stream}, account {ctx.account} not found."
    )
    assert (code, message) == ("ResourceNotFoundException", expected), (
        f"SubscribeToShard with the earlier registration's ARN gave {code!r} {message!r}"
    )

    by_name = kinesis.describe_stream_consumer(StreamARN=stream_arn, ConsumerName=consumer)
    current = by_name["ConsumerDescription"]["ConsumerARN"]
    assert current == new_arn, (
        f"DescribeStreamConsumer by name resolved to a different ARN than the second registration: "
        f"same as the old one: {current == old_arn!r}"
    )
    assert _consumer_status(kinesis, old_arn) is None, (
        "DescribeStreamConsumer still finds the deregistered consumer's ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
