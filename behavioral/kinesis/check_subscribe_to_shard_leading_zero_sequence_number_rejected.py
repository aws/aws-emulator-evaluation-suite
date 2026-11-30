"""subscribe-to-shard-leading-zero-sequence-number-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-leading-zero-sequence-number-rejected"
GROUP = "enhanced-fan-out"
SERVICES = ["kinesis"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    stream = result.get("EventStream")
    if stream is not None:
        stream.close()
    raise AssertionError(f"expected SubscribeToShard to be refused, but it opened: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    # Bounded inside the suite's cleanup budget.
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _consumer_active(kin, consumer_arn: str, budget_s: float) -> str:
    """Poll the consumer until ACTIVE; returns the last status read."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = kin.describe_stream_consumer(ConsumerARN=consumer_arn)["ConsumerDescription"]
        status = desc["ConsumerStatus"]
        if status == "ACTIVE" or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _first_put(kin, name: str, data: bytes, attempts: int = 8) -> dict:
    """PutRecord, retried while a just-created stream is not yet visible to writes."""
    for n in range(attempts):
        try:
            return kin.put_record(StreamName=name, Data=data, PartitionKey="pk")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or n == attempts - 1:
                raise
            time.sleep(min(2.0, 0.25 * 2**n))
    raise AssertionError("unreachable")


def _read_events(response, want: int, max_events: int = 12) -> list[dict]:
    """Records pushed over the subscription until ``want`` arrive or ``max_events`` events pass."""
    records: list[dict] = []
    stream = response["EventStream"]
    try:
        for n, event in enumerate(stream, start=1):
            assert "SubscribeToShardEvent" in event, f"subscription pushed a non-record event: {event!r}"
            records.extend(event["SubscribeToShardEvent"]["Records"])
            if len(records) >= want or n >= max_events:
                break
    finally:
        stream.close()
    return records


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c6", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """SubscribeToShard refuses an AT_SEQUENCE_NUMBER position written with a leading zero,
    opens no subscription for it, and the same number without the zero streams from that record.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_SubscribeToShard.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/enhanced-consumers.html
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-kin-seqpat-")

    kin.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kin, name), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]
    shards = kin.describe_stream(StreamName=name)["StreamDescription"]["Shards"]
    assert len(shards) == 1, f"a one-shard stream described {len(shards)} shards"
    shard_id = shards[0]["ShardId"]

    consumer_name = ctx.unique_name("sim2real-behav-efo-")
    consumer = kin.register_stream_consumer(StreamARN=stream_arn, ConsumerName=consumer_name)
    consumer_arn = consumer["Consumer"]["ConsumerARN"]
    ctx.on_cleanup(
        _teardown(
            lambda arn=consumer_arn: kin.deregister_stream_consumer(ConsumerARN=arn),
            "ResourceNotFoundException",
        )
    )
    timeout_s = _budget_s(ctx, 120.0, 60.0)
    status = _consumer_active(kin, consumer_arn, budget_s=timeout_s)
    if status != "ACTIVE" and timeout_s < 120.0:
        raise TimeoutError(
            f"consumer never became ACTIVE; last status {status!r}: the run budget ended first; "
            "not graded"
        )
    assert status == "ACTIVE", f"consumer never became ACTIVE; last status {status!r}"

    first = _first_put(kin, name, b"before-the-position")
    second = kin.put_record(StreamName=name, Data=b"at-the-position", PartitionKey="pk")
    seq = second["SequenceNumber"]
    assert seq.isdigit() and not seq.startswith("0"), f"PutRecord returned sequence {seq!r}"

    padded = "0" + seq
    code, message = _refusal(
        lambda: kin.subscribe_to_shard(
            ConsumerARN=consumer_arn,
            ShardId=shard_id,
            StartingPosition={"Type": "AT_SEQUENCE_NUMBER", "SequenceNumber": padded},
        )
    )
    assert code == "ValidationException", f"a leading-zero sequence number gave {code!r}: {message!r}"
    prefix = "1 validation error detected: Value '"
    suffix = (
        "' at 'startingPosition.sequenceNumber' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: ^(0|([1-9]\\d{0,128}))$"
    )
    assert message.startswith(prefix) and message.endswith(suffix), (
        f"refusal message was {message!r}, expected {prefix!r}<value>{suffix!r}"
    )
    echoed = message[len(prefix) : -len(suffix)]
    assert echoed.startswith("0") and echoed.isdigit() and len(echoed) == len(padded), (
        f"the refusal echoed a value of {len(echoed)} characters, not the zero-padded number sent"
    )

    # A subscription opened by the refused call would make this one, seconds later, ResourceInUse.
    opened = kin.subscribe_to_shard(
        ConsumerARN=consumer_arn,
        ShardId=shard_id,
        StartingPosition={"Type": "AT_SEQUENCE_NUMBER", "SequenceNumber": seq},
    )
    records = _read_events(opened, want=1)
    assert records, "the subscription at the legal sequence number pushed no records"
    head = records[0]
    assert head["SequenceNumber"] == seq, (
        f"stream began at {head['SequenceNumber']!r}, expected the requested {seq!r}"
    )
    assert head["Data"] == b"at-the-position", f"first record carried {head['Data']!r}"
    sequences = [r["SequenceNumber"] for r in records]
    assert first["SequenceNumber"] not in sequences, (
        f"the record before the position was pushed too: {sequences!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
