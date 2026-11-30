"""published-version-invocation-logs-to-a-version-qualified-stream."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "published-version-invocation-logs-to-a-version-qualified-stream"
GROUP = "function-versions"
SERVICES = ["lambda", "logs"]

_SOURCE = (
    "def handler(event, context):\n"
    "    print('marker ' + event['token'] + ' ' + context.function_version)\n"
    "    return {'ok': True}\n"
)
_BASIC_EXECUTION = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s} s")
            time.sleep(interval_s)


def _drop_role(iam, role: str) -> None:
    iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC_EXECUTION)
    iam.delete_role(RoleName=role)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried while the fresh execution role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Handler="app.handler",
                                Role=role_arn, Code={"ZipFile": _package()}, Timeout=15,
                                Tags={"sim2real": CHECK})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)


def _events_until_report(logs, group: str, request_id: str) -> list:
    """Every event of ``group`` once the REPORT line of ``request_id`` is readable."""
    deadline = time.monotonic() + 120
    while True:
        try:
            pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group)
            events = [e for page in pages for e in page["events"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            events = []
        if any(e["message"].startswith(f"REPORT RequestId: {request_id}") for e in events):
            return events
        if time.monotonic() > deadline:
            raise AssertionError(f"no REPORT line for the invocation in {group} within 120 s")
        time.sleep(3)


def _stream_of(events: list, request_id: str) -> str:
    streams = {e["logStreamName"] for e in events
               if e["message"].startswith(f"START RequestId: {request_id} ")}
    assert len(streams) == 1, f"the START line of an invocation sits on {len(streams)} streams"
    return streams.pop()


@tags("axis:happy-path", "cap:c3", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """An invocation of a published version logs on a stream named with that version in brackets,
    apart from the $LATEST invocation's stream, and its START line names the version.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    fn = ctx.unique_name("sim2real-xsvc-ver-")
    role = ctx.unique_name("sim2real-xsvc-ver-")
    group = f"/aws/lambda/{fn}"
    token = uuid.uuid4().hex

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC_EXECUTION)

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first published version is {version!r}, expected '1'"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=version, WaiterConfig={"Delay": 1, "MaxAttempts": 60})

    payload = json.dumps({"token": token}).encode()
    pinned = lam.invoke(FunctionName=fn, Qualifier=version, Payload=payload)
    latest = lam.invoke(FunctionName=fn, Payload=payload)
    for label, resp in (("version 1", pinned), ("$LATEST", latest)):
        assert "FunctionError" not in resp, f"the {label} handler failed: {resp['Payload'].read()!r}"
    pinned_id = pinned["ResponseMetadata"]["RequestId"]
    latest_id = latest["ResponseMetadata"]["RequestId"]

    _events_until_report(logs, group, pinned_id)
    events = _events_until_report(logs, group, latest_id)
    lines = {e["message"].rstrip("\n") for e in events}
    for rid, qual in ((pinned_id, "1"), (latest_id, "$LATEST")):
        start = f"START RequestId: {rid} Version: {qual}"
        assert start in lines, f"missing {start!r} among {sorted(lines)!r}"
        assert f"marker {token} {qual}" in lines, (
            f"the handler print of the {qual} invocation is missing from {sorted(lines)!r}")

    pinned_stream = _stream_of(events, pinned_id)
    latest_stream = _stream_of(events, latest_id)
    assert re.fullmatch(r"\d{4}/\d{2}/\d{2}/\[1\][0-9a-f]{32}", pinned_stream), (
        f"the version 1 stream is named {pinned_stream!r}, expected <yyyy/mm/dd>/[1]<32 hex>")
    assert re.fullmatch(r"\d{4}/\d{2}/\d{2}/\[\$LATEST\][0-9a-f]{32}", latest_stream), (
        f"the $LATEST stream is named {latest_stream!r}, expected <yyyy/mm/dd>/[$LATEST]<32 hex>")
    for stream, own, other in ((pinned_stream, pinned_id, latest_id),
                               (latest_stream, latest_id, pinned_id)):
        on_stream = [e["message"] for e in events if e["logStreamName"] == stream]
        assert any(own in m for m in on_stream), f"stream {stream!r} lacks its own invocation"
        assert not any(other in m for m in on_stream), (
            f"stream {stream!r} also holds lines of the other qualifier's invocation")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
