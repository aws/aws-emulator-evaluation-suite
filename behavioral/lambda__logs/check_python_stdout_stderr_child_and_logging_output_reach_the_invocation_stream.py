"""python-stdout-stderr-child-and-logging-output-reach-the-invocation-stream."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python-stdout-stderr-child-and-logging-output-reach-the-invocation-stream"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_SOURCE = """\
import logging
import subprocess
import sys

def handler(event, context):
    tag = event["tag"]
    print("stdout " + tag, flush=True)
    sys.stderr.write("stderr " + tag + "\\n")
    sys.stderr.flush()
    subprocess.run([sys.executable, "-c", "print('child ' + " + repr(tag) + ")"], check=True)
    logging.getLogger().warning("logger %s", tag)
    return {"seen": context.aws_request_id}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _execution_role(ctx, iam, fn: str) -> str:
    """A role Lambda can assume that may write only the function's default log group."""
    name = ctx.unique_name("sim2real-xsvc-pyo-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    iam.put_role_policy(
        RoleName=name, PolicyName="write-own-logs",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [group_arn, f"{group_arn}:*"],
        }]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-own-logs"), "NoSuchEntity"
    ))
    return arn


def _create(lam, fn: str, role_arn: str) -> None:
    """CreateFunction, waiting through the window in which a new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, MemorySize=128, Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _group_events(logs, group: str) -> list[dict]:
    try:
        pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group)
        return [e for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _line(event: dict) -> str:
    return event["message"].rstrip("\n")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Output a python function writes to stdout, to stderr, from a child process and through the
    root logger reaches the invocation's log stream once each, inside that request's START..REPORT.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-pyout-")
    group = f"/aws/lambda/{fn}"
    role_arn = _execution_role(ctx, ctx.client("iam"), fn)

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    calls = []
    for n in range(2):
        tag = ctx.unique_name(f"sim2real-tag{n}-")
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"tag": tag}).encode())
        assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
            f"invoke {n} answered {resp['StatusCode']!r} with error {resp.get('FunctionError')!r}"
        )
        rid = json.loads(resp["Payload"].read())["seen"]
        assert rid == resp["ResponseMetadata"]["RequestId"], (
            f"handler saw request id of length {len(rid)}, not the invoke response's"
        )
        calls.append((tag, rid))

    def ready(events: list[dict]) -> bool:
        lines = {_line(e) for e in events}
        return all(any(x.startswith(f"REPORT RequestId: {rid}") for x in lines)
                   and f"child {tag}" in lines for tag, rid in calls)

    deadline = time.monotonic() + 120
    events = _group_events(logs, group)
    while not ready(events):
        assert time.monotonic() < deadline, (
            f"{group} did not hold both invocations' lines within 120 s; it holds {len(events)}"
        )
        time.sleep(3)
        events = _group_events(logs, group)

    for tag, rid in calls:
        def by_text(text: str) -> list[dict]:
            return [e for e in events if _line(e) == text]

        starts = [e for e in events if _line(e).startswith(f"START RequestId: {rid} ")]
        reports = [e for e in events if _line(e).startswith(f"REPORT RequestId: {rid}\t")]
        assert len(starts) == 1 and len(reports) == 1, (
            f"request {tag!r}: {len(starts)} START and {len(reports)} REPORT lines, expected 1 each"
        )
        stream = starts[0]["logStreamName"]
        lo, hi = starts[0]["timestamp"], reports[0]["timestamp"]
        for text in (f"stdout {tag}", f"stderr {tag}", f"child {tag}"):
            hits = by_text(text)
            assert len(hits) == 1, f"{text!r} appeared {len(hits)} times, expected once"
            assert hits[0]["logStreamName"] == stream, (
                f"{text!r} landed in another stream than its request's START line"
            )
            assert lo <= hits[0]["timestamp"] <= hi, (
                f"{text!r} at {hits[0]['timestamp']} lies outside START..REPORT [{lo}, {hi}]"
            )

        logged = [e for e in events if _line(e).endswith(f"\tlogger {tag}")]
        assert len(logged) == 1, f"the logger line for {tag!r} appeared {len(logged)} times"
        fields = _line(logged[0]).split("\t")
        assert len(fields) == 4 and fields[0] == "[WARNING]", (
            f"logger line split into {len(fields)} tab fields starting {fields[0]!r}, "
            "expected [WARNING], a timestamp, the request id and the message"
        )
        assert fields[2] == rid, (
            f"logger line for {tag!r} names a request id other than its own invocation's"
        )
        assert fields[1].endswith("Z") and fields[1][:4].isdigit(), (
            f"logger timestamp field {fields[1]!r} is not a UTC ISO-8601 instant"
        )
        assert logged[0]["logStreamName"] == stream and lo <= logged[0]["timestamp"] <= hi, (
            f"logger line for {tag!r} lies outside its request's stream or START..REPORT window"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
