"""subscribe-to-shard-takeover-after-five-seconds-ends-incumbent-with-resource-in-use."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "subscribe-to-shard-takeover-after-five-seconds-ends-incumbent-with-resource-in-use"
GROUP = "consumers"
SERVICES = ["kinesis"]

# The documented window after a successful SubscribeToShard in which a repeat call conflicts;
# the takeover call is made only once the incumbent has been open longer than this.
_CONFLICT_WINDOW_S = 5.0
_HOLD_S = _CONFLICT_WINDOW_S + 2.0


def _until(probe, accept, label, limit_s=180.0, step_s=2.0):
    """Poll ``probe()`` until ``accept`` holds on its value; raise naming ``label`` on timeout."""
    stop = time.monotonic() + limit_s
    while True:
        value = probe()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not reached in {limit_s}s; last value {value!r}")
        time.sleep(step_s)


def _absent(call, code):
    """True once ``call`` raises ClientError ``code``; any other error propagates."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _make_stream(ctx, kds):
    name = ctx.unique_name("sim2real-kds-takeover-")
    for attempt in range(6):
        try:
            kds.create_stream(
                StreamName=name, ShardCount=1,
                StreamModeDetails={"StreamMode": "PROVISIONED"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # CreateStream has a low per-account call rate; back off a bounded few times.
            if exc.response["Error"]["Code"] != "LimitExceededException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)

    def _remove(n=name):
        try:
            kds.delete_stream(StreamName=n, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        _until(
            lambda: _absent(lambda: kds.describe_stream_summary(StreamName=n),
                            "ResourceNotFoundException"),
            bool, f"stream {n} removed", limit_s=240.0,
        )

    ctx.on_cleanup(_remove)
    summary = _until(
        lambda: kds.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", f"stream {name} ACTIVE",
    )
    return name, summary["StreamARN"]


def _listed_shards(kds, name):
    """The stream's shards; a stream that has only just turned ACTIVE may not list yet."""
    try:
        return kds.list_shards(StreamName=name)["Shards"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _make_consumer(ctx, kds, stream_arn):
    label = ctx.unique_name("sim2real-kds-reader-")
    arn = kds.register_stream_consumer(
        StreamARN=stream_arn, ConsumerName=label, Tags={"sim2real": CHECK},
    )["Consumer"]["ConsumerARN"]
    assert re.fullmatch(rf"{re.escape(stream_arn)}/consumer/{re.escape(label)}:\d+", arn), (
        f"RegisterStreamConsumer minted a ConsumerARN of length {len(arn)} that is not "
        "<stream ARN>/consumer/<name>:<creation timestamp>"
    )

    def _remove(a=arn):
        try:
            kds.deregister_stream_consumer(ConsumerARN=a)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(
            lambda: _absent(lambda: kds.describe_stream_consumer(ConsumerARN=a),
                            "ResourceNotFoundException"),
            bool, "consumer deregistered",
        )

    ctx.on_cleanup(_remove)
    _until(
        lambda: kds.describe_stream_consumer(ConsumerARN=arn)["ConsumerDescription"],
        lambda d: d["ConsumerStatus"] == "ACTIVE", f"consumer {label} ACTIVE",
    )
    return label, arn


def _open(kds, consumer_arn, shard_id):
    """An open event stream; a consumer that just turned ACTIVE may briefly answer in-use."""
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
    raise AssertionError("SubscribeToShard retries exhausted")


def _collect(events, want, limit_s=90.0):
    """Record payloads read from ``events`` until ``want`` have arrived; a fault fails."""
    stop = time.monotonic() + limit_s
    got = []
    try:
        for event in events:
            body = event.get("SubscribeToShardEvent")
            assert body is not None, f"expected a SubscribeToShardEvent, got {sorted(event)!r}"
            got.extend(bytes(r["Data"]) for r in body["Records"])
            if len(got) >= want or time.monotonic() > stop:
                return got
    except EventStreamError as exc:
        raise AssertionError(
            f"a live subscription faulted with {exc.response['Error']!r} after {got!r}"
        ) from exc
    raise AssertionError(f"the subscription closed after delivering only {got!r}")


def _hold_open(events, until):
    """Read ``events`` until the monotonic instant ``until``; the subscription must not fault."""
    seen = 0
    try:
        for _event in events:
            seen += 1
            if time.monotonic() >= until:
                return seen
    except EventStreamError as exc:
        raise AssertionError(
            f"the incumbent subscription faulted with {exc.response['Error']!r} after {seen} "
            "events, before any other subscription was opened"
        ) from exc
    raise AssertionError(f"the incumbent subscription closed by itself after {seen} events")


def _ending(events, limit_s=120.0):
    """(code, message, payloads) of the error event that ends ``events``."""
    stop = time.monotonic() + limit_s
    late = []
    try:
        for event in events:
            body = event.get("SubscribeToShardEvent")
            if body is not None:
                late.extend(bytes(r["Data"]) for r in body["Records"])
            if time.monotonic() > stop:
                raise AssertionError(
                    f"the incumbent kept streaming {limit_s}s after it was taken over"
                )
    except EventStreamError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), late
    raise AssertionError("the incumbent subscription closed with no error event")


# timing:real-time — lease: 5 s https://docs.aws.amazon.com/kinesis/latest/APIReference/API_SubscribeToShard.html
@tags("axis:rejection", "cap:c2", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A SubscribeToShard made 5 s or more after a live one takes the consumer-shard pair over: it is
    accepted and streams, and the older subscription ends with a ResourceInUseException event.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_SubscribeToShard.html
    """
    kds = ctx.client("kinesis")
    name, stream_arn = _make_stream(ctx, kds)
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}",
        stream_arn,
    ), f"DescribeStreamSummary returned a StreamARN of length {len(stream_arn)} not shaped as a stream ARN"
    shards = _until(
        lambda: _listed_shards(kds, name), bool, f"stream {name} shard listed",
    )
    shard_id = shards[0]["ShardId"]
    assert re.fullmatch(r"shardId-\d{12}", shard_id), (
        f"ListShards returned ShardId {shard_id!r}, expected shardId- and 12 digits"
    )
    label, consumer_arn = _make_consumer(ctx, kds, stream_arn)

    early = b"takeover-before"
    kds.put_record(StreamName=name, Data=early, PartitionKey="p")

    incumbent = _open(kds, consumer_arn, shard_id)
    opened = time.monotonic()
    challenger = None
    try:
        first = _collect(incumbent, 1)
        assert first == [early], f"the incumbent delivered {first!r}, expected {[early]!r}"
        # The takeover is documented only once the incumbent is at least 5 s old.
        _hold_open(incumbent, opened + _HOLD_S)

        try:
            challenger = kds.subscribe_to_shard(
                ConsumerARN=consumer_arn, ShardId=shard_id,
                StartingPosition={"Type": "TRIM_HORIZON"},
            )["EventStream"]
        except ClientError as exc:
            raise AssertionError(
                f"SubscribeToShard made {_HOLD_S}s after a live one was refused with "
                f"{exc.response['Error']!r}; it is documented to take the subscription over"
            ) from exc

        code, message, late = _ending(incumbent)
        # The message names the subscription by its run-specific parts; grade it with those masked.
        masked = message or ""
        for value, mask in (
            (label, "<consumer>"), (name, "<stream>"), (shard_id, "<shard>"),
            (ctx.account, "<account>"),
        ):
            masked = masked.replace(value, mask)
        expected = (
            "ResourceInUseException",
            "Another active subscription exists for this consumer: "
            "<account>:<stream>:<shard>:<consumer>",
        )
        assert (code, masked) == expected, (
            f"the taken-over subscription ended with {(code, masked)!r} once its account, "
            f"stream, shard and consumer were masked, expected {expected!r}"
        )
        assert set(late) <= {early}, f"the incumbent delivered unexpected records {late!r}"

        replay = _collect(challenger, 1)
        assert replay == [early], (
            f"the new subscription from TRIM_HORIZON delivered {replay!r}, expected {[early]!r}"
        )
        later = b"takeover-after"
        kds.put_record(StreamName=name, Data=later, PartitionKey="p")
        fresh = _collect(challenger, 1)
        assert fresh == [later], (
            f"the subscription that took over delivered {fresh!r} after a new write, "
            f"expected {[later]!r}"
        )
    finally:
        incumbent.close()
        if challenger is not None:
            challenger.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
