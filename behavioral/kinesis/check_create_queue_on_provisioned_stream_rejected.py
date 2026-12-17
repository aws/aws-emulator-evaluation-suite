"""create-queue-on-provisioned-stream-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-on-provisioned-stream-rejected"
GROUP = "queue-placement"
SERVICES = ["kinesis"]

def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else min(default, max(left - 60.0, 5.0))


def _gone(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_queue(kinesis, arn: str, budget_s: float) -> None:
    """Delete the queue and wait until DescribeQueue no longer finds it."""
    try:
        kinesis.delete_queue(QueueARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kinesis.describe_queue(QueueARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"queue still present {budget_s:.0f}s after DeleteQueue")
        time.sleep(2)


def _active_arn(kinesis, stream: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        s = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if s["StreamStatus"] == "ACTIVE":
            return s["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {s['StreamStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _queue_names(kinesis, stream_arn: str) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"StreamFilter": [{"StreamARN": stream_arn}]}
    while True:
        page = kinesis.list_queues(**kwargs)
        names.update(q["QueueName"] for q in page["QueueSummaries"])
        if not page.get("NextToken"):
            return names
        kwargs = {"NextToken": page["NextToken"]}


def _stream(ctx, kinesis, prefix: str, **mode) -> str:
    name = ctx.unique_name(prefix)
    kinesis.create_stream(StreamName=name, Tags={"sim2real": CHECK}, **mode)
    ctx.on_cleanup(lambda: _gone(lambda: kinesis.delete_stream(StreamName=name,
                                                              EnforceConsumerDeletion=True),
                                 "ResourceNotFoundException"))
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A queue can be created only on an on-demand stream: CreateQueue on a provisioned stream is
    refused and lists no queue there, while the identical request on an on-demand twin goes ACTIVE.
    """
    kinesis = ctx.client("kinesis")
    fixed = _stream(ctx, kinesis, "sim2real-kqp-", ShardCount=1,
                    StreamModeDetails={"StreamMode": "PROVISIONED"})
    elastic = _stream(ctx, kinesis, "sim2real-kqo-", StreamModeDetails={"StreamMode": "ON_DEMAND"})
    fixed_arn = _active_arn(kinesis, fixed, _left(ctx, 120.0))
    elastic_arn = _active_arn(kinesis, elastic, _left(ctx, 120.0))

    def request(name: str, stream_arn: str) -> dict:
        return {"QueueName": name, "Tags": {"sim2real": CHECK},
                "StreamConfigurationList": [{"StreamARN": stream_arn,
                                             "StartingPosition": {"Type": "LATEST"}}]}

    control_name = ctx.unique_name("sim2real-kq-ok-")
    control = kinesis.create_queue(**request(control_name, elastic_arn))["QueueDescription"]
    ctx.on_cleanup(lambda arn=control["QueueARN"]: _drop_queue(kinesis, arn, 180.0))
    deadline = time.monotonic() + _left(ctx, 180.0)
    while (status := kinesis.describe_queue(QueueARN=control["QueueARN"])[
            "QueueDescription"]["QueueStatus"]) != "ACTIVE":
        assert time.monotonic() < deadline, f"the on-demand queue stayed {status!r}"
        time.sleep(2)

    refused_name = ctx.unique_name("sim2real-kq-no-")
    try:
        made = kinesis.create_queue(**request(refused_name, fixed_arn))["QueueDescription"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda arn=made["QueueARN"]: _drop_queue(kinesis, arn, 180.0))
        raise AssertionError(f"CreateQueue on a provisioned stream was accepted: {made['QueueStatus']!r}")
    assert got == ("ValidationException",
                   f"Request is invalid. Stream {fixed} under account {ctx.account} is in "
                   "Provisioned mode. Please enable On-demand mode to use this feature."), (
        f"CreateQueue on a provisioned stream answered {got!r}"
    )

    assert refused_name not in _queue_names(kinesis, fixed_arn), (
        "the refused queue is listed on the provisioned stream"
    )
    assert control_name in _queue_names(kinesis, elastic_arn), (
        "the control queue is not listed on the on-demand stream"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
