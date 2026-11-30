"""subscribe-to-shard-open-subscription-ends-not-found-when-stream-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-open-subscription-ends-not-found-when-stream-deleted"
GROUP = "consumers"
SERVICES = ["kinesis"]


def _wait_for(read, done, what, budget_s=180.0, pause_s=2.0):
    """Return the first ``read()`` that satisfies ``done``; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {seen!r}")
        time.sleep(pause_s)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    stream = got.get("EventStream") if isinstance(got, dict) else None
    if stream is not None:
        stream.close()
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _new_stream(ctx, kds):
    name = ctx.unique_name("sim2real-efo-gone-")
    for attempt in range(6):
        try:
            kds.create_stream(
                StreamName=name, ShardCount=1,
                StreamModeDetails={"StreamMode": "PROVISIONED"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # CreateStream is rate limited per account; back off and stop.
            if exc.response["Error"]["Code"] != "LimitExceededException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)

    def _drop_stream(n=name):
        try:
            kds.delete_stream(StreamName=n, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        _wait_for(
            lambda: _stream_gone(kds, n), bool, f"stream {n} deleted", budget_s=240.0,
        )

    ctx.on_cleanup(_drop_stream)
    _wait_for(
        lambda: kds.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", f"stream {name} ACTIVE",
    )
    return name


def _stream_gone(kds, name):
    try:
        kds.describe_stream_summary(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _shards(kds, name):
    """The stream's shards, or [] while a just-ACTIVE stream is not yet listable."""
    try:
        return kds.list_shards(StreamName=name)["Shards"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _consumer_gone(kds, consumer_arn):
    try:
        kds.describe_stream_consumer(ConsumerARN=consumer_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _add_consumer(ctx, kds, stream_arn, consumer_name):
    arn = kds.register_stream_consumer(
        StreamARN=stream_arn, ConsumerName=consumer_name, Tags={"sim2real": CHECK},
    )["Consumer"]["ConsumerARN"]
    assert re.fullmatch(rf"{re.escape(stream_arn)}/consumer/{re.escape(consumer_name)}:\d+", arn), (
        f"RegisterStreamConsumer returned a ConsumerARN of length {len(arn)}, expected "
        "<stream ARN>/consumer/<consumer name>:<digits>"
    )

    def _drop_consumer(a=arn):
        try:
            kds.deregister_stream_consumer(ConsumerARN=a)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _wait_for(lambda: _consumer_gone(kds, a), bool, f"consumer {a} gone")

    ctx.on_cleanup(_drop_consumer)
    _wait_for(
        lambda: kds.describe_stream_consumer(ConsumerARN=arn)["ConsumerDescription"],
        lambda d: d["ConsumerStatus"] == "ACTIVE", f"consumer {consumer_name} ACTIVE",
    )
    return arn


def _subscribe(kds, consumer_arn, shard_id):
    # A just-ACTIVE consumer can briefly answer ResourceInUseException; retry a bounded few times.
    for attempt in range(8):
        try:
            return kds.subscribe_to_shard(
                ConsumerARN=consumer_arn, ShardId=shard_id,
                StartingPosition={"Type": "TRIM_HORIZON"},
            )["EventStream"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(2)
    raise AssertionError("unreachable")


def _first_payloads(events, count, budget_s=90.0):
    """Payloads from the open subscription until ``count`` records have arrived."""
    deadline = time.monotonic() + budget_s
    got = []
    for event in events:
        body = event.get("SubscribeToShardEvent")
        assert body is not None, f"expected a SubscribeToShardEvent, got keys {sorted(event)!r}"
        got.extend(bytes(r["Data"]) for r in body["Records"])
        if len(got) >= count:
            return got
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"the subscription delivered only {got!r} within {budget_s}s")


def _healthy_events(events, seconds):
    """Events read over ``seconds`` from a subscription whose stream still exists; none may fault."""
    deadline = time.monotonic() + seconds
    seen = []
    try:
        for event in events:
            seen.append(event)
            if time.monotonic() > deadline:
                return seen
    except EventStreamError as exc:
        raise AssertionError(
            f"the subscription faulted with {exc.response['Error']!r} while its stream still "
            f"existed, after {len(seen)} events"
        ) from exc
    raise AssertionError(f"the subscription ended after {len(seen)} events on a live stream")


def _terminal_error(events, budget_s=240.0):
    """(code, message, records seen) of the error event that ends the subscription."""
    deadline = time.monotonic() + budget_s
    extra = []
    try:
        for event in events:
            body = event.get("SubscribeToShardEvent")
            if body is not None:
                extra.extend(bytes(r["Data"]) for r in body["Records"])
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"the subscription was still pushing events {budget_s}s after its stream "
                    f"was deleted, with no error event"
                )
    except EventStreamError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), extra
    raise AssertionError(
        "the subscription ended without an error event after its stream was deleted"
    )


@tags("axis:rejection", "cap:c2", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An open SubscribeToShard event stream ends with a ResourceNotFoundException error event once
    its stream is deleted, and the deleted stream and its consumer ARN are then refused as not found.
    """
    kds = ctx.client("kinesis")
    name = _new_stream(ctx, kds)
    stream_arn = kds.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    assert stream_arn == f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{name}", (
        "DescribeStreamSummary returned a StreamARN not shaped "
        "arn:aws:kinesis:<region>:<account>:stream/<name>"
    )
    shard_id = _wait_for(
        lambda: _shards(kds, name), bool, f"stream {name} lists its shard",
    )[0]["ShardId"]
    assert re.fullmatch(r"shardId-\d{12}", shard_id), (
        f"ListShards returned a ShardId {shard_id!r}, expected shardId- and 12 digits"
    )

    consumer_name = ctx.unique_name("sim2real-efo-reader-")
    consumer_arn = _add_consumer(ctx, kds, stream_arn, consumer_name)

    payload = b"efo-record-before-stream-delete"
    kds.put_record(StreamName=name, Data=payload, PartitionKey="pk-1")

    events = _subscribe(kds, consumer_arn, shard_id)
    try:
        got = _first_payloads(events, 1)
        assert got == [payload], f"the open subscription delivered {got!r}, expected {[payload]!r}"
        idle = _healthy_events(events, seconds=6.0)
        assert idle, "the open subscription pushed no event over 6s on its live stream"

        kds.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
        code, message, extra = _terminal_error(events)
    finally:
        events.close()

    _wait_for(lambda: _stream_gone(kds, name), bool, f"stream {name} deleted", budget_s=240.0)
    in_band = (
        "ResourceNotFoundException",
        f"Shard {shard_id} in stream {name} under account {ctx.account} does not exist",
    )
    assert (code, message) == in_band, (
        f"the subscription ended with error event {(code, message)!r}, expected {in_band!r}"
    )
    assert extra == [], f"the subscription redelivered records before its error event: {extra!r}"

    gone = ("ResourceNotFoundException", f"Stream {name} under account {ctx.account} not found.")
    put_refused = _refusal(
        lambda: kds.put_record(StreamName=name, Data=payload, PartitionKey="pk-1")
    )
    assert put_refused == gone, (
        f"PutRecord to the deleted stream answered {put_refused!r}, expected {gone!r}"
    )
    sub_refused = _refusal(
        lambda: kds.subscribe_to_shard(
            ConsumerARN=consumer_arn, ShardId=shard_id,
            StartingPosition={"Type": "TRIM_HORIZON"},
        )
    )
    assert sub_refused == gone, (
        f"SubscribeToShard with the deleted stream's consumer answered {sub_refused!r}, "
        f"expected {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
