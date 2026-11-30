"""distribution-update-on-deleted-stream-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-update-on-deleted-stream-arn-rejected"
GROUP = "record-distribution"
SERVICES = ["kinesis"]


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _settled(fn):
    """``fn()``, retried with backoff while a stream just reported ACTIVE is not yet found by it."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(min(0.5 * 2**attempt, 4.0))
    raise AssertionError("unreachable: the last attempt either returns or raises")


def _drop_stream(kinesis, name):
    """Delete the stream unless it is already gone, then wait until it cannot be described."""
    try:
        kinesis.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While its stream exists an ARN draws the provisioned-mode refusal; once the stream is deleted
    the same strategy update answers ResourceNotFoundException, so existence is checked first.
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-gone-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    live = _refusal(
        lambda: _settled(
            lambda: kinesis.update_stream_record_distribution_strategy(
                StreamARN=arn, RecordDistributionStrategy="AUTO"
            )
        )
    )
    live_want = (
        "ValidationException",
        f"Request is invalid. Stream {name} under account {ctx.account} is in Provisioned mode.",
    )
    assert live == live_want, f"on the live stream the update answered {live!r}, expected {live_want!r}"

    _drop_stream(kinesis, name)
    gone_want = ("ResourceNotFoundException", f"Stream {name} under account {ctx.account} not found.")
    described = _refusal(lambda: kinesis.describe_stream_summary(StreamARN=arn))
    assert described == gone_want, (
        f"describing the deleted stream by ARN answered {described!r}, expected {gone_want!r}"
    )

    dead = _refusal(
        lambda: kinesis.update_stream_record_distribution_strategy(
            StreamARN=arn, RecordDistributionStrategy="AUTO"
        )
    )
    assert dead == gone_want, (
        f"the update on the deleted stream's ARN answered {dead!r}, expected {gone_want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
