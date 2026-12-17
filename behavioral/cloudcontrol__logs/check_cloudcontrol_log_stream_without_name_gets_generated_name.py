"""cloudcontrol-log-stream-without-name-gets-generated-name."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-log-stream-without-name-gets-generated-name"
GROUP = "lifecycle"
SERVICES = ["cloudcontrol", "logs"]

STREAM_TYPE = "AWS::Logs::LogStream"
URL_SAFE = re.compile(r"[A-Za-z0-9_-]{1,512}")
SETTLED = frozenset({"SUCCESS", "FAILED", "CANCEL_COMPLETE"})


def _window(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 20))


def _settled(cc, ctx, request_token: str, cap_s: float = 180.0) -> dict:
    """GetResourceRequestStatus once the request has settled."""
    end = time.monotonic() + _window(ctx, cap_s)
    while True:
        event = cc.get_resource_request_status(RequestToken=request_token)["ProgressEvent"]
        if event.get("OperationStatus") in SETTLED:
            return event
        if time.monotonic() > end:
            raise AssertionError(f"stream request had not settled by the deadline: {event!r}")
        time.sleep(2)


def _stream_names(logs, group: str) -> list[str]:
    names = []
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        names.extend(s["logStreamName"] for s in page.get("logStreams", []))
    return names


def _drop_group(logs, group: str) -> None:
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_created_stream(cc, logs, ctx, request_token: str, group: str) -> None:
    """Remove the stream the create request made, through the native API."""
    event = _settled(cc, ctx, request_token, cap_s=90)
    ident = event.get("Identifier") or ""
    if "|" not in ident:
        return
    try:
        logs.delete_log_stream(logGroupName=group, logStreamName=ident.split("|", 1)[1])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A log stream created through Cloud Control from a LogGroupName alone gets a generated name:
    the Identifier is '<group>|<name>', and CloudWatch Logs lists exactly that stream in the group.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-xsvc-streamgen-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    assert _stream_names(logs, group) == [], "a freshly created log group already lists streams"

    started = cc.create_resource(
        TypeName=STREAM_TYPE, DesiredState=json.dumps({"LogGroupName": group}), ClientToken=str(uuid.uuid4())
    )["ProgressEvent"]
    ctx.on_cleanup(lambda t=started["RequestToken"], g=group: _drop_created_stream(cc, logs, ctx, t, g))
    assert started.get("OperationStatus") in ("PENDING", "IN_PROGRESS", "SUCCESS"), (
        f"create answered OperationStatus {started.get('OperationStatus')!r}"
    )

    done = _settled(cc, ctx, started["RequestToken"])
    assert done.get("OperationStatus") == "SUCCESS", f"the stream create did not succeed: {done!r}"
    ident = done.get("Identifier") or ""
    head, sep, generated = ident.partition("|")
    assert (head, sep) == (group, "|") and generated, (
        f"Identifier {ident!r} is not '<log group name>|<generated stream name>'"
    )
    assert URL_SAFE.fullmatch(generated), f"generated stream name {generated!r} is not URL-safe characters"

    deadline = time.monotonic() + _window(ctx, 60)
    listed = _stream_names(logs, group)
    while listed != [generated] and time.monotonic() < deadline:
        time.sleep(2)
        listed = _stream_names(logs, group)
    assert listed == [generated], f"DescribeLogStreams lists {listed!r}, expected exactly [{generated!r}]"

    props = json.loads(cc.get_resource(TypeName=STREAM_TYPE, Identifier=ident)["ResourceDescription"]["Properties"])
    assert props == {"LogGroupName": group, "LogStreamName": generated}, (
        f"GetResource Properties {props!r}, expected the group and the generated stream name"
    )



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
