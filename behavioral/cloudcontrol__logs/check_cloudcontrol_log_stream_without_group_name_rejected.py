"""cloudcontrol-log-stream-without-group-name-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-log-stream-without-group-name-rejected"
GROUP = "validation"
SERVICES = ["cloudcontrol", "logs"]

LOG_STREAM = "AWS::Logs::LogStream"


def _refused(call) -> tuple[str, str]:
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected Cloud Control to refuse the request, it answered {reply!r}")


def _streams_in(logs, group: str) -> list[str]:
    pages = logs.get_paginator("describe_log_streams").paginate(logGroupName=group)
    return [s["logStreamName"] for page in pages for s in page.get("logStreams", [])]


def _delete_group(logs, group: str) -> None:
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_stream(logs, group: str, stream: str) -> None:
    try:
        logs.delete_log_stream(logGroupName=group, logStreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _limit(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(30.0, min(cap_s, left - 20)))


def _final_event(cc, ctx, token: str) -> dict:
    """The request's ProgressEvent once it is no longer PENDING or IN_PROGRESS."""
    limit = _limit(ctx, 120.0)
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event.get("OperationStatus") not in ("PENDING", "IN_PROGRESS", "CANCEL_IN_PROGRESS"):
            return event
        if time.monotonic() > limit:
            raise AssertionError(f"the stream request is still running: {event!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log stream desired state naming only LogStreamName is refused with the model validation
    error and no stream appears; adding the LogGroupName creates exactly that stream in the group.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-logs-logstream.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-xsvc-nogroup-")
    stream = ctx.unique_name("sim2real-xsvc-stream-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _delete_group(logs, g))

    got = _refused(
        lambda: cc.create_resource(
            TypeName=LOG_STREAM, DesiredState=json.dumps({"LogStreamName": stream}), ClientToken=str(uuid.uuid4())
        )
    )
    want = ("ValidationException", "Model validation failed (#: required key [LogGroupName] not found)")
    assert got == want, f"a stream without its group gave {got!r}, expected {want!r}"
    assert _streams_in(logs, group) == [], "a refused stream request left a stream in the group"

    accepted = cc.create_resource(
        TypeName=LOG_STREAM,
        DesiredState=json.dumps({"LogGroupName": group, "LogStreamName": stream}),
        ClientToken=str(uuid.uuid4()),
    )["ProgressEvent"]
    ctx.on_cleanup(lambda g=group, s=stream: _delete_stream(logs, g, s))
    final = _final_event(cc, ctx, accepted["RequestToken"])
    assert (final.get("OperationStatus"), final.get("Identifier")) == ("SUCCESS", f"{group}|{stream}"), (
        f"the control create settled as {final!r}"
    )
    deadline = _limit(ctx, 60.0)
    names = _streams_in(logs, group)
    while names != [stream] and time.monotonic() < deadline:
        time.sleep(2)
        names = _streams_in(logs, group)
    assert names == [stream], f"DescribeLogStreams lists {names!r}, expected [{stream!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
