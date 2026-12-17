"""create-queue-built-in-dead-letter-without-max-receive-count-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-built-in-dead-letter-without-max-receive-count-rejected"
GROUP = "queues"
SERVICES = ["kinesis"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ready_stream(kin, name: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        info = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if info["StreamStatus"] == "ACTIVE":
            return info["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {info['StreamStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _queue_names(kin, stream_arn: str) -> set:
    """Names of the queues ListQueues reports on this stream, every page read."""
    names: set = set()
    kwargs = {"StreamFilter": [{"StreamARN": stream_arn}]}
    while True:
        page = kin.list_queues(**kwargs)
        names |= {q["QueueName"] for q in page["QueueSummaries"]}
        if not page.get("NextToken"):
            return names
        kwargs = {"NextToken": page["NextToken"]}


def _retire_queue(kin, arn: str) -> None:
    """Delete the queue and poll DescribeQueue until it reports not-found."""
    kin.delete_queue(QueueARN=arn)
    deadline = time.monotonic() + 45
    while True:
        try:
            kin.describe_queue(QueueARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("DescribeQueue still answers 45s after DeleteQueue")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQueue refuses BUILT_IN dead-letter handling with no MaxReceiveCount and creates nothing;
    the same request with MaxReceiveCount set creates the queue with that configuration.
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-behav-kq-dlcfg-")
    kin.create_stream(
        StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"}, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _ready_stream(kin, stream, max(30.0, ctx.time_left() * 0.3))
    sources = [{"StreamARN": stream_arn, "StartingPosition": {"Type": "LATEST"}}]
    refused_name = f"{stream}-refused"

    def _create(name: str, dead_letter: dict) -> dict:
        return kin.create_queue(
            QueueName=name,
            StreamConfigurationList=sources,
            QueueAttributes={"DeadLetterConfiguration": dead_letter},
            Tags={"sim2real": CHECK},
        )

    code, message = _refusal(lambda: _create(refused_name, {"TargetType": "BUILT_IN"}))
    assert (code, message) == (
        "ValidationException",
        "MaxReceiveCount is required when DeadLetterConfiguration TargetType is BUILT_IN.",
    ), (
        f"BUILT_IN without MaxReceiveCount answered {code!r}: {message!r}"
    )
    names = _queue_names(kin, stream_arn)
    assert refused_name not in names, "ListQueues reports the refused queue on the stream"

    accepted_name = f"{stream}-accepted"
    made = _create(accepted_name, {"TargetType": "BUILT_IN", "MaxReceiveCount": 3})["QueueDescription"]
    ctx.on_cleanup(
        _teardown(lambda arn=made["QueueARN"]: _retire_queue(kin, arn), "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesis:{ctx.region}:{ctx.account}:queue/\S+", made["QueueARN"]
    ), f"QueueARN has an unexpected shape: {made['QueueARN']!r}"
    assert made["QueueStatus"] in ("CREATING", "ACTIVE"), f"new queue status {made['QueueStatus']!r}"

    deadline = time.monotonic() + max(30.0, ctx.time_left() * 0.3)
    while True:
        desc = kin.describe_queue(QueueARN=made["QueueARN"])["QueueDescription"]
        if desc["QueueStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"queue still {desc['QueueStatus']!r} at the deadline")
        time.sleep(2)
    got = desc["QueueAttributes"]["DeadLetterConfiguration"]
    assert got == {"TargetType": "BUILT_IN", "MaxReceiveCount": 3}, f"DeadLetterConfiguration {got!r}"
    assert desc["StreamConfigurationList"][0]["StreamARN"] == stream_arn, "queue names another stream"

    names = _queue_names(kin, stream_arn)
    assert accepted_name in names, f"ListQueues on the stream lists {len(names)} queue(s), not the new one"
    assert refused_name not in names, "the refused queue appeared after the accepted one was created"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
