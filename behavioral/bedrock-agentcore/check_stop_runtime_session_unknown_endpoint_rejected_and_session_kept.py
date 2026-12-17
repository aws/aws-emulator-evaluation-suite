"""stop-runtime-session-unknown-endpoint-rejected-and-session-kept."""

from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-runtime-session-unknown-endpoint-rejected-and-session-kept"
GROUP = "data-plane"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "iam", "logs", "s3"]

# The agent counts POSTs in process memory, so the number it answers is a property of the
# microVM that served the request: it only grows while the same session keeps its compute.
_TALLY_AGENT = """\
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

SEEN = [0]


class Tally(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/ping":
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "Healthy"}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        SEEN[0] += 1
        body = json.dumps({"tally": SEEN[0]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Tally).serve_forever()
"""

_SETTLING = ("CREATING", "UPDATING")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StopRuntimeSession naming an endpoint the runtime never had is refused with
    ResourceNotFoundException and leaves the session's process running; the same stop on the
    DEFAULT endpoint then ends it, so the next invoke on that id starts a fresh process.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-sessions.html
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    runtime_arn = _deploy_tally_runtime(ctx, control)

    session = "sim2real-kept-" + uuid.uuid4().hex
    assert _tally(data, runtime_arn, session) == 1, "a new session's process must start at 1"
    got = _tally(data, runtime_arn, session)
    assert got == 2, f"the session must keep its process between invokes, tally {got!r}"

    endpoint = ("sim2real_absent_" + uuid.uuid4().hex)[:48]
    code, message = _refusal(
        lambda: data.stop_runtime_session(
            agentRuntimeArn=runtime_arn, runtimeSessionId=session, qualifier=endpoint
        )
    )
    expected = (
        "ResourceNotFoundException",
        f"No endpoint or agent found with qualifier '{endpoint}' for agent '{runtime_arn}'",
    )
    assert (code, message) == expected, f"expected {expected!r}, got {(code, message)!r}"

    got = _tally(data, runtime_arn, session)
    assert got == 3, f"the refused stop must leave the session's process running, tally {got!r}"

    stopped = data.stop_runtime_session(agentRuntimeArn=runtime_arn, runtimeSessionId=session)
    assert stopped["runtimeSessionId"] == session, (
        f"StopRuntimeSession should echo the stopped session id, got {stopped['runtimeSessionId']!r}"
    )
    got = _tally(data, runtime_arn, session)
    assert got == 1, f"the accepted stop must end the process, next tally {got!r} instead of 1"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tally(data, runtime_arn, session_id):
    """Invoke once and return the agent's tally; a session still provisioning answers 409 first."""
    delay = 1.0
    for attempt in range(10):
        try:
            resp = data.invoke_agent_runtime(
                agentRuntimeArn=runtime_arn,
                runtimeSessionId=session_id,
                contentType="application/json",
                accept="application/json",
                payload=b"{}",
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RetryableConflictException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        assert resp["runtimeSessionId"] == session_id, (
            f"InvokeAgentRuntime answered for another session id: {resp['runtimeSessionId']!r}"
        )
        return json.loads(resp["response"].read())["tally"]
    raise AssertionError("unreachable")


def _deploy_tally_runtime(ctx, control):
    """A READY runtime serving the tally agent from a zip in the check's own bucket."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-tally-").lower()[:63]
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("tally.py", _TALLY_AGENT)
    key = "code/tally.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=archive.getvalue())

    role_name = ctx.unique_name("sim2real-tally-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="tally-runtime",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "logs:CreateLogGroup",
                            "logs:CreateLogStream",
                            "logs:PutLogEvents",
                        ],
                        "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*",
                    },
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": f"arn:aws:s3:::{bucket}/{key}",
                    },
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="tally-runtime"),
            "NoSuchEntity",
        )
    )

    name = ("sim2real_tally_" + uuid.uuid4().hex)[:48]
    created = None
    delay = 2.0
    for attempt in range(10):
        try:
            created = control.create_agent_runtime(
                agentRuntimeName=name,
                agentRuntimeArtifact={
                    "codeConfiguration": {
                        "code": {"s3": {"bucket": bucket, "prefix": key}},
                        "runtime": "PYTHON_3_13",
                        "entryPoint": ["tally.py"],
                    }
                },
                roleArn=role_arn,
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable: CreateAgentRuntime refuses it until IAM propagates.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    runtime_id = created["agentRuntimeId"]
    ctx.on_cleanup(
        lambda: _reap_log_group(ctx, logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT")
    )
    ctx.on_cleanup(lambda: _delete_runtime(ctx, control, runtime_id))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", runtime_id), (
        f"agentRuntimeId is not the runtime name plus a 10-character suffix: {len(runtime_id)} chars"
    )
    runtime_arn = created["agentRuntimeArn"]
    expected_arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/{runtime_id}"
    assert runtime_arn == expected_arn, (
        "agentRuntimeArn does not name this Region, account and runtime id"
    )

    status = _settled_status(ctx, control, runtime_id, 900.0)
    assert status["status"] == "READY", (
        f"runtime ended {status['status']!r}, expected READY: {status.get('failureReason')!r}"
    )
    return runtime_arn


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _settled_status(ctx, control, runtime_id, cap_s):
    """The runtime once it leaves CREATING/UPDATING; raises when the capped wait runs out first."""
    budget_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        got = control.get_agent_runtime(agentRuntimeId=runtime_id)
        if got["status"] not in _SETTLING:
            return got
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended with the runtime still {got['status']!r}")
            raise AssertionError(f"runtime still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _delete_runtime(ctx, control, runtime_id):
    """Delete once the runtime has settled, then wait until it is gone, so nothing it uses goes first."""
    try:
        _settled_status(ctx, control, runtime_id, 900.0)
        control.delete_agent_runtime(agentRuntimeId=runtime_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    budget_s = _budget_s(ctx, 600.0)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            control.get_agent_runtime(agentRuntimeId=runtime_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            if _budget_spent(ctx):
                raise TimeoutError("run budget ended before DeleteAgentRuntime finished")
            raise AssertionError(f"runtime still present {budget_s:.0f}s after DeleteAgentRuntime")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, except the resource's not-found."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _reap_log_group(ctx, logs, name, *, reads=3, interval_s=2.0, cap_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    budget_s = _budget_s(ctx, cap_s)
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
                if _budget_spent(ctx):
                    raise TimeoutError(f"run budget ended with log group {name} still present")
                raise AssertionError(f"log group still present after {budget_s:.0f}s of deletes")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
