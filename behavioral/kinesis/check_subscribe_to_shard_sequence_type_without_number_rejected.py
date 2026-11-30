"""subscribe-to-shard-sequence-type-without-number-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-sequence-type-without-number-rejected"
GROUP = "enhanced-fan-out"
SERVICES = ["kinesis"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _await_writable(kds, stream: str) -> None:
    """Poll until the new stream takes a write; its data plane can lag ACTIVE briefly."""
    for attempt in range(10):
        try:
            kds.list_shards(StreamName=stream)
            kds.put_record(StreamName=stream, Data=b"ready", PartitionKey="ready")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(2)
    raise AssertionError(f"stream {stream!r} refused writes for 20 s after reaching ACTIVE")


def _drop_stream(kds, name: str) -> None:
    kds.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kds.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _await_active_consumer(kds, consumer_arn: str) -> None:
    deadline = time.monotonic() + 120
    status = None
    while time.monotonic() < deadline:
        status = kds.describe_stream_consumer(ConsumerARN=consumer_arn)[
            "ConsumerDescription"]["ConsumerStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"consumer status was {status!r} after 120 s, never ACTIVE")


def _records_from(event_stream, budget_events: int = 30) -> list[dict]:
    """Records delivered on the subscription, read until one arrives or the event budget ends."""
    got: list[dict] = []
    for i, event in enumerate(event_stream):
        got.extend(event.get("SubscribeToShardEvent", {}).get("Records", []))
        if got or i >= budget_events:
            break
    return got


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """SubscribeToShard at AT_SEQUENCE_NUMBER with no SequenceNumber is refused with
    InvalidArgumentException; the same call naming the record's sequence number is then not
    refused with ResourceInUseException and pushes exactly that record."""
    kds = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-efo-pos-")
    kds.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kds, stream), "ResourceNotFoundException"))
    kds.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _await_writable(kds, stream)
    summary = kds.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]

    payload = f"marker-{stream}".encode()
    put = kds.put_record(StreamName=stream, Data=payload, PartitionKey="only")
    shard_id, seq = put["ShardId"], put["SequenceNumber"]

    consumer_name = ctx.unique_name("sim2real-efo-c-")
    consumer_arn = kds.register_stream_consumer(
        StreamARN=stream_arn, ConsumerName=consumer_name
    )["Consumer"]["ConsumerARN"]
    # The stream's own teardown, which runs after this one, waits until stream and consumer are gone.
    ctx.on_cleanup(_teardown(lambda: kds.deregister_stream_consumer(ConsumerARN=consumer_arn),
                             "ResourceNotFoundException"))
    _await_active_consumer(kds, consumer_arn)

    code, message = _refusal(lambda: kds.subscribe_to_shard(
        ConsumerARN=consumer_arn, ShardId=shard_id,
        StartingPosition={"Type": "AT_SEQUENCE_NUMBER"},
    ))
    assert code == "InvalidArgumentException", (
        f"AT_SEQUENCE_NUMBER without a SequenceNumber answered {code!r} ({message!r})"
    )
    want = (
        "Must either specify (1) AT_SEQUENCE_NUMBER or AFTER_SEQUENCE_NUMBER and "
        "StartingSequenceNumber or (2) TRIM_HORIZON or LATEST and no StartingSequenceNumber. "
        "Request specified AT_SEQUENCE_NUMBER and no StartingSequenceNumber."
    )
    assert message == want, f"refusal message was {message!r}, expected {want!r}"

    # The legal neighbour: the same position type carrying the record's sequence number.
    resp = kds.subscribe_to_shard(
        ConsumerARN=consumer_arn, ShardId=shard_id,
        StartingPosition={"Type": "AT_SEQUENCE_NUMBER", "SequenceNumber": seq},
    )
    records = _records_from(resp["EventStream"])
    resp["EventStream"].close()
    assert [bytes(r["Data"]) for r in records] == [payload], (
        f"the subscription at the record's sequence number pushed "
        f"{[bytes(r['Data'])[:40] for r in records]!r}, expected only the marker record"
    )
    assert records[0]["SequenceNumber"] == seq, (
        f"first pushed record carried sequence {records[0]['SequenceNumber']!r}, "
        f"expected the one PutRecord returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
