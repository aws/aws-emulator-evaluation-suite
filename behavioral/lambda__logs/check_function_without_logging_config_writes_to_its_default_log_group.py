"""function-without-logging-config-writes-to-its-default-log-group."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-without-logging-config-writes-to-its-default-log-group"
GROUP = "function-logging"
SERVICES = ["lambda", "logs"]

_SOURCE = (
    "def handler(event, context):\n"
    "    print('marker ' + event['token'])\n"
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function created with no logging configuration reports /aws/lambda/<name> as its group,
    and its first invocation lands in that group, kept without expiry, on a dated $LATEST stream.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    fn = ctx.unique_name("sim2real-xsvc-dflt-")
    role = ctx.unique_name("sim2real-xsvc-dflt-")
    default_group = f"/aws/lambda/{fn}"
    token = uuid.uuid4().hex

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC_EXECUTION)

    ctx.on_cleanup(lambda: _reap_log_group(logs, default_group))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 60})

    logging = lam.get_function_configuration(FunctionName=fn)["LoggingConfig"]
    assert logging == {"LogFormat": "Text", "LogGroup": default_group}, (
        f"LoggingConfig of a function created without one is {logging!r}, expected Text format "
        f"in {default_group!r}")

    before = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"token": token}).encode())
    after = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    assert "FunctionError" not in resp, f"the handler failed: {resp['Payload'].read()!r}"
    request_id = resp["ResponseMetadata"]["RequestId"]

    events = _events_until_report(logs, default_group, request_id)
    lines = [e["message"].rstrip("\n") for e in events]
    assert f"START RequestId: {request_id} Version: $LATEST" in lines, (
        f"no START line for the invocation on $LATEST among {lines!r}")
    assert f"marker {token}" in lines, f"the handler's print is missing from {lines!r}"
    assert f"END RequestId: {request_id}" in lines, f"no END line for the invocation in {lines!r}"

    streams = {e["logStreamName"] for e in events}
    assert len(streams) == 1, f"one cold invocation wrote to {len(streams)} streams"
    stream = streams.pop()
    shape = re.fullmatch(r"(\d{4}/\d{2}/\d{2})/\[\$LATEST\][0-9a-f]{32}", stream)
    assert shape, f"stream name {stream!r} is not <yyyy/mm/dd>/[$LATEST]<32 hex>"
    assert shape.group(1) in (before, after), (
        f"stream date {shape.group(1)!r} is not the invocation's UTC date {before!r}")

    groups = logs.describe_log_groups(logGroupNamePrefix=default_group)["logGroups"]
    found = [g for g in groups if g["logGroupName"] == default_group]
    assert len(found) == 1, f"DescribeLogGroups lists {len(found)} groups named {default_group!r}"
    assert "retentionInDays" not in found[0], (
        f"the default group expires after {found[0]['retentionInDays']!r} days, expected no expiry")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
