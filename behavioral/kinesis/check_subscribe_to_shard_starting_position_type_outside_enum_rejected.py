"""subscribe-to-shard-starting-position-type-outside-enum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-starting-position-type-outside-enum-rejected"
GROUP = "enhanced-fan-out"
SERVICES = ["kinesis"]

# The enum set in the order the refusal lists it.
ITERATOR_TYPES = "[AFTER_SEQUENCE_NUMBER, LATEST, AT_TIMESTAMP, AT_SEQUENCE_NUMBER, TRIM_HORIZON]"
NOT_YET_ADDRESSABLE = {"ResourceNotFoundException", "ResourceInUseException"}


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    stream = answer.get("EventStream") if isinstance(answer, dict) else None
    if stream is not None:
        stream.close()
    raise AssertionError(f"expected a refusal, the subscription was opened: {answer!r}")


def _remove_stream(kin, stream: str) -> None:
    """Delete the stream with its consumers, then wait until it is gone."""
    for attempt in range(5):
        try:
            kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
            break
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 4:
                raise
            time.sleep(min(2 ** attempt, 4))
    kin.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _remove_consumer(kin, consumer_arn: str) -> None:
    """Deregister the consumer; the stream's own delete then removes whatever is left of it."""
    try:
        kin.deregister_stream_consumer(ConsumerARN=consumer_arn)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _consumer_status_when_settled(kin, consumer_arn: str, budget_s: float) -> str:
    """The consumer's status, read until it leaves CREATING or the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = kin.describe_stream_consumer(ConsumerARN=consumer_arn)[
            "ConsumerDescription"
        ]["ConsumerStatus"]
        if status != "CREATING" or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _first_records(events, budget_s: float) -> list[dict]:
    """Records from the subscription's events until one event carries some, within budget."""
    deadline = time.monotonic() + budget_s
    for event in events:
        batch = event.get("SubscribeToShardEvent", {}).get("Records", [])
        if batch:
            return batch
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"the subscription delivered no record within {budget_s:.0f}s")


@tags(
    "axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """SubscribeToShard refuses a StartingPosition Type outside the shard iterator types with
    ValidationException; the same consumer then subscribes at TRIM_HORIZON and gets the record.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_StartingPosition.html
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-efo-")
    kin.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda s=stream: _remove_stream(kin, s))
    kin.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    stream_arn = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    own_arn = rf"arn:aws[a-z-]*:kinesis:{ctx.region}:{ctx.account}:stream/{stream}"
    assert re.fullmatch(own_arn, stream_arn), (
        f"the stream ARN {stream_arn!r} is not the stream's own ARN form"
    )

    shards: list[dict] = []
    for attempt in range(10):
        try:
            shards = kin.list_shards(StreamName=stream)["Shards"]
            break
        except ClientError as err:
            if err.response["Error"]["Code"] not in NOT_YET_ADDRESSABLE or attempt == 9:
                raise
            time.sleep(2)
    assert len(shards) == 1, f"a one-shard stream lists {len(shards)} shard(s)"
    shard = shards[0]["ShardId"]

    consumer = kin.register_stream_consumer(
        StreamARN=stream_arn, ConsumerName=ctx.unique_name("sim2real-efo-c-")
    )["Consumer"]
    consumer_arn = consumer["ConsumerARN"]
    ctx.on_cleanup(lambda c=consumer_arn: _remove_consumer(kin, c))
    assert consumer_arn.startswith(f"{stream_arn}/consumer/"), (
        "the consumer ARN does not extend the stream ARN with /consumer/<name>:<timestamp>"
    )
    left = ctx.time_left()
    status = _consumer_status_when_settled(
        kin, consumer_arn, 90.0 if left is None else max(30.0, left - 120.0)
    )
    assert status == "ACTIVE", f"the consumer stayed {status!r} instead of reaching ACTIVE"

    put = kin.put_record(StreamName=stream, Data=b"fan-out probe", PartitionKey="p")
    assert put["ShardId"] == shard, f"the record went to {put['ShardId']!r}, not the only shard"

    for bad in ("EARLIEST", "latest"):
        got = _refused(
            lambda b=bad: kin.subscribe_to_shard(
                ConsumerARN=consumer_arn, ShardId=shard, StartingPosition={"Type": b}
            )
        )
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'startingPosition.type' failed to "
            f"satisfy constraint: Member must satisfy enum value set: {ITERATOR_TYPES}",
        )
        assert got == want, f"StartingPosition Type {bad!r} answered {got!r}, expected {want!r}"

    # A refused call holds no subscription, so the next one on the same shard is accepted.
    opened = kin.subscribe_to_shard(
        ConsumerARN=consumer_arn, ShardId=shard, StartingPosition={"Type": "TRIM_HORIZON"}
    )
    events = opened["EventStream"]
    try:
        records = _first_records(events, 60.0)
    finally:
        events.close()
    got_records = [(r["SequenceNumber"], r["Data"], r["PartitionKey"]) for r in records]
    assert got_records == [(put["SequenceNumber"], b"fan-out probe", "p")], (
        f"the TRIM_HORIZON subscription delivered {got_records!r}, expected only the written record"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
