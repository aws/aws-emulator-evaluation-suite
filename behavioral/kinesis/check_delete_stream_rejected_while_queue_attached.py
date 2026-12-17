"""delete-stream-rejected-while-queue-attached."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-stream-rejected-while-queue-attached"
GROUP = "queues"
SERVICES = ["kinesis"]

_STREAM_ARN = re.compile(r"^arn:aws[a-z-]*:kinesis:([a-z0-9-]+):(\d{12}):stream/(\S+)$")
_QUEUE_ARN = re.compile(r"^arn:aws[a-z-]*:kinesis:([a-z0-9-]+):(\d{12}):queue/[0-9a-z]+$")


def _window(ctx, cap_s: float) -> float:
    """How long one wait may run: cap_s, shortened to leave the check room to clean up."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(20.0, min(cap_s, left - 60.0))


def _until(ctx, probe, what: str, cap_s: float = 240.0):
    """Return probe()'s first truthy answer, polling every 2 s; raise once the window closes."""
    deadline = time.monotonic() + _window(ctx, cap_s)
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) fn() is refused with; raises if fn() succeeds instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _missing(fn) -> bool:
    """True once fn() answers ResourceNotFoundException; any other error propagates."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_queue(ctx, kin, arn: str) -> None:
    try:
        kin.delete_queue(QueueARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(ctx, lambda: _missing(lambda: kin.describe_queue(QueueARN=arn)),
           "the queue to be deleted", cap_s=180.0)


def _drop_stream(kin, name: str) -> None:
    try:
        kin.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stream(kin, arn: str) -> dict:
    return kin.describe_stream_summary(StreamARN=arn)["StreamDescriptionSummary"]


def _queue(kin, arn: str) -> dict:
    return kin.describe_queue(QueueARN=arn)["QueueDescription"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteStream is refused while a queue is attached, even with EnforceConsumerDeletion;
    the queue keeps describing ACTIVE with its defaults, and the same call succeeds once it is gone.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/queues-getting-started.html
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-behav-kq-hold-")
    kin.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=stream: _drop_stream(kin, n))
    stream_arn = _until(
        ctx,
        lambda: (lambda s: s["StreamARN"] if s["StreamStatus"] == "ACTIVE" else None)(
            kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]),
        "the stream to become ACTIVE",
    )
    match = _STREAM_ARN.match(stream_arn)
    assert match and match.groups() == (ctx.region, ctx.account, stream), (
        f"DescribeStreamSummary returned a stream ARN of unexpected shape: {stream_arn!r}")

    queue = ctx.unique_name("sim2real-behav-kq-hold-q-")
    queue_arn = kin.create_queue(
        QueueName=queue,
        StreamConfigurationList=[{"StreamARN": stream_arn}],
        Tags={"sim2real": CHECK},
    )["QueueDescription"]["QueueARN"]
    ctx.on_cleanup(lambda a=queue_arn: _drop_queue(ctx, kin, a))
    match = _QUEUE_ARN.match(queue_arn)
    assert match and match.groups() == (ctx.region, ctx.account), (
        f"CreateQueue returned a queue ARN of unexpected shape: {queue_arn!r}")

    before = _until(ctx, lambda: (lambda q: q if q["QueueStatus"] == "ACTIVE" else None)(
        _queue(kin, queue_arn)), "the queue to become ACTIVE")
    assert before["QueueName"] == queue, f"DescribeQueue named the queue {before['QueueName']!r}"
    assert before["QueueAttributes"] == {
        "VisibilityTimeoutSeconds": 30,
        "DeadLetterConfiguration": {"TargetType": "BUILT_IN", "MaxReceiveCount": 6},
    }, f"a queue created without attributes described {before['QueueAttributes']!r}"
    configs = before["StreamConfigurationList"]
    assert [(c["StreamARN"], c["StartingPosition"]["Type"]) for c in configs] == [
        (stream_arn, "LATEST")], f"the queue's stream configuration is {configs!r}"

    code, message = _refusal(
        lambda: kin.delete_stream(StreamARN=stream_arn, EnforceConsumerDeletion=True))
    assert code == "ResourceInUseException", f"DeleteStream with a queue attached answered {code!r}"
    assert message.startswith("Stream ") and message.endswith(
        " cannot be deleted because it is associated with one or more queues."
        " Delete all associated queues before deleting the stream."), (
        f"DeleteStream with a queue attached said {message!r}")

    held = _stream(kin, stream_arn)
    assert (held["StreamStatus"], held["QueueCount"]) == ("ACTIVE", 1), (
        f"after the refused delete the stream reads status {held['StreamStatus']!r}, "
        f"queues {held['QueueCount']!r}")
    after = _queue(kin, queue_arn)
    assert after == before, f"the refused DeleteStream changed the queue: {before!r} -> {after!r}"

    kin.delete_queue(QueueARN=queue_arn)
    _until(ctx, lambda: _missing(lambda: kin.describe_queue(QueueARN=queue_arn)),
           "the queue to be deleted")
    _until(ctx, lambda: _stream(kin, stream_arn)["QueueCount"] == 0,
           "the stream to report no queues")

    kin.delete_stream(StreamARN=stream_arn, EnforceConsumerDeletion=True)
    _until(ctx, lambda: _missing(lambda: kin.describe_stream_summary(StreamARN=stream_arn)),
           "the stream to be deleted once its queue was gone", cap_s=300.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
