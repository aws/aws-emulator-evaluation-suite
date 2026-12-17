"""subscribe-to-shard-at-sequence-number-of-sibling-shard-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-at-sequence-number-of-sibling-shard-rejected"
GROUP = "consumers"
SERVICES = ["kinesis"]


def _until(read, ok, what, budget_s=180.0):
    """Return ``read()`` once ``ok`` holds on it; raise naming ``what`` when the budget runs out."""
    limit = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{what}: still {value!r} after {budget_s}s")
        time.sleep(2)


def _gone(call):
    """True when ``call`` is answered ResourceNotFoundException; another error propagates."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _two_shard_stream(ctx, kds):
    name = ctx.unique_name("sim2real-kds-sibling-")
    for attempt in range(5):
        try:
            kds.create_stream(
                StreamName=name, ShardCount=2,
                StreamModeDetails={"StreamMode": "PROVISIONED"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # CreateStream is rate limited per account; a few spaced attempts absorb a burst.
            if exc.response["Error"]["Code"] != "LimitExceededException" or attempt == 4:
                raise
            time.sleep(2 ** attempt)

    def _drop(n=name):
        try:
            kds.delete_stream(StreamName=n, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        _until(lambda: _gone(lambda: kds.describe_stream_summary(StreamName=n)), bool,
               f"stream {n} deletion", budget_s=240.0)

    ctx.on_cleanup(_drop)
    summary = _until(
        lambda: kds.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", f"stream {name} reaching ACTIVE",
    )
    return name, summary["StreamARN"]


def _open_shards(kds, name):
    """The stream's shards, or none while a stream just reported ACTIVE is not yet listable."""
    try:
        return kds.list_shards(StreamName=name)["Shards"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _consumer(ctx, kds, stream_arn):
    label = ctx.unique_name("sim2real-kds-seqreader-")
    arn = kds.register_stream_consumer(
        StreamARN=stream_arn, ConsumerName=label, Tags={"sim2real": CHECK},
    )["Consumer"]["ConsumerARN"]

    def _drop(a=arn):
        try:
            kds.deregister_stream_consumer(ConsumerARN=a)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(lambda: _gone(lambda: kds.describe_stream_consumer(ConsumerARN=a)), bool,
               "consumer deregistration")

    ctx.on_cleanup(_drop)
    _until(
        lambda: kds.describe_stream_consumer(ConsumerARN=arn)["ConsumerDescription"]["ConsumerStatus"],
        lambda s: s == "ACTIVE", f"consumer {label} reaching ACTIVE",
    )
    return arn


def _from_sequence(kds, consumer_arn, shard_id, sequence):
    """SubscribeToShard at ``sequence``; a consumer just turned ACTIVE may briefly answer in-use."""
    position = {"Type": "AT_SEQUENCE_NUMBER", "SequenceNumber": sequence}
    for attempt in range(8):
        try:
            return kds.subscribe_to_shard(
                ConsumerARN=consumer_arn, ShardId=shard_id, StartingPosition=position,
            )["EventStream"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(2)
    raise AssertionError("SubscribeToShard was never accepted")


def _first_records(events, budget_s=90.0):
    """The payloads of the first event that carries records; an error event fails the check."""
    limit = time.monotonic() + budget_s
    try:
        for event in events:
            body = event.get("SubscribeToShardEvent")
            assert body is not None, f"the subscription pushed an event keyed {sorted(event)!r}"
            if body["Records"]:
                return [bytes(r["Data"]) for r in body["Records"]]
            if time.monotonic() > limit:
                break
    except EventStreamError as exc:
        raise AssertionError(
            f"the subscription on the record's own shard ended with {exc.response['Error']!r}"
        ) from exc
    raise AssertionError(f"the subscription on the record's own shard delivered nothing in {budget_s}s")


def _refused(call):
    """(code, message) ``call`` is refused with; an accepted subscription is read and fails the check."""
    try:
        events = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    try:
        first = next(iter(events), None)
    except EventStreamError as exc:
        raise AssertionError(
            f"SubscribeToShard was accepted and then ended with error event {exc.response['Error']!r}"
        ) from exc
    finally:
        events.close()
    raise AssertionError(f"SubscribeToShard was accepted and pushed {first!r}")


@tags("axis:rejection", "cap:c2", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A sequence number belongs to the shard that minted it: SubscribeToShard AT_SEQUENCE_NUMBER on a
    sibling shard of the same stream is refused, while the same position on its own shard streams it.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_SubscribeToShard.html
    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_StartingPosition.html
    """
    kds = ctx.client("kinesis")
    name, stream_arn = _two_shard_stream(ctx, kds)
    shards = _until(lambda: _open_shards(kds, name), lambda s: len(s) == 2,
                    f"stream {name} listing its two shards")
    home, sibling = sorted(shards, key=lambda s: int(s["HashKeyRange"]["StartingHashKey"]))
    home_id, sibling_id = home["ShardId"], sibling["ShardId"]
    assert home_id != sibling_id, f"ListShards listed one ShardId twice: {home_id!r}"

    payload = b"minted-on-the-lower-hash-range-shard"
    put = kds.put_record(
        StreamName=name, Data=payload, PartitionKey="k",
        ExplicitHashKey=home["HashKeyRange"]["StartingHashKey"],
    )
    assert put["ShardId"] == home_id, (
        f"PutRecord with the lower shard's starting hash key landed on {put['ShardId']!r}, "
        f"expected {home_id!r}"
    )
    sequence = put["SequenceNumber"]

    consumer_arn = _consumer(ctx, kds, stream_arn)

    got = _refused(lambda: _from_sequence(kds, consumer_arn, sibling_id, sequence))
    expected = (
        "InvalidArgumentException",
        f"Invalid StartingSequenceNumber. It encodes {home_id}, while it was used in a call "
        f"to a shard with {sibling_id}",
    )
    assert got == expected, (
        f"SubscribeToShard on the sibling shard at the other shard's sequence number answered "
        f"{got!r}, expected {expected!r}"
    )

    events = _from_sequence(kds, consumer_arn, home_id, sequence)
    try:
        delivered = _first_records(events)
    finally:
        events.close()
    assert delivered == [payload], (
        f"SubscribeToShard at the record's own sequence number on its own shard delivered "
        f"{delivered!r}, expected {[payload]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
