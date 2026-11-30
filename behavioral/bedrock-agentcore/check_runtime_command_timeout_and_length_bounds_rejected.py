"""runtime-command-timeout-and-length-bounds-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-command-timeout-and-length-bounds-rejected"
GROUP = "runtime-command"
SERVICES = ["bedrock-agentcore"]

_EVENTSTREAM = "application/vnd.amazon.eventstream"

#: A minimal agent: /ping answers healthy and /invocations answers an empty JSON object.
_AGENT_SOURCE = """\
from http.server import BaseHTTPRequestHandler, HTTPServer


class Agent(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name!r} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _code_bucket(ctx, s3) -> str:
    """A bucket holding the agent's code package; emptied and deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-rtcmd-pkg").lower()[:63]
    params = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, the one Region whose buckets carry none.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _empty_and_delete() -> None:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("agent.py", _AGENT_SOURCE)
    s3.put_object(Bucket=bucket, Key="bundle/agent.zip", Body=package.getvalue())
    return bucket


def _execution_role(ctx, iam, bucket: str) -> str:
    """A role AgentCore assumes to fetch the package and write the runtime's logs."""
    role = ctx.unique_name("sim2real-rtcmd-exec")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/bundle/*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="agent-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="agent-access"),
                             "NoSuchEntity"))
    return arn


def _ready_runtime(ctx) -> str:
    """Create a code-package runtime, wait for READY and return its ARN; deleted at cleanup."""
    s3, iam, logs = ctx.client("s3"), ctx.client("iam"), ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    bucket = _code_bucket(ctx, s3)
    role_arn = _execution_role(ctx, iam, bucket)
    name = "sim2real_rtcmd_" + uuid.uuid4().hex[:12]
    created = None
    for attempt in range(8):
        try:
            created = control.create_agent_runtime(
                agentRuntimeName=name, roleArn=role_arn,
                agentRuntimeArtifact={"codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": "bundle/agent.zip"}},
                    "runtime": "PYTHON_3_13", "entryPoint": ["agent.py"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    runtime_id = created["agentRuntimeId"]
    group = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    def _delete_and_wait() -> None:
        control.delete_agent_runtime(agentRuntimeId=runtime_id)
        deadline = time.monotonic() + 300
        while True:
            try:
                control.get_agent_runtime(agentRuntimeId=runtime_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"runtime {runtime_id} still present 300s after its delete")
            time.sleep(2)

    ctx.on_cleanup(_teardown(_delete_and_wait, "ResourceNotFoundException"))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", runtime_id), (
        f"agentRuntimeId has {len(runtime_id)} characters and is not the runtime name, '-' and ten "
        f"alphanumerics")
    runtime_arn = created["agentRuntimeArn"]
    assert runtime_arn == f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/{runtime_id}", (
        "agentRuntimeArn is not this account's runtime ARN in this Region ending in agentRuntimeId")
    deadline = time.monotonic() + 600
    status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2)
        status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
    assert status == "READY", f"the runtime settled in {status!r}, expected 'READY'"
    return runtime_arn


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the command to be refused, it was accepted: {result!r}")


def _send(data, runtime_arn: str, session: str, command: str, timeout_s: int):
    """Start one command; the response's stream is not yet read."""
    return data.invoke_agent_runtime_command(
        agentRuntimeArn=runtime_arn, runtimeSessionId=session, contentType="application/json",
        accept=_EVENTSTREAM, body={"command": command, "timeout": timeout_s})


def _stop_event(resp) -> dict:
    """The contentStop payload that ends an accepted command's stream."""
    chunks = [event["chunk"] for event in resp["stream"]]
    assert chunks and "contentStop" in chunks[-1], f"the stream ended with {chunks[-1:]!r}"
    return chunks[-1]["contentStop"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A command timeout outside 1..3600 s and a command over 65536 characters are refused before
    anything runs, while 1 s, 3600 s and exactly 65536 characters are accepted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-execute-command.html
    """
    data = ctx.client("bedrock-agentcore")
    runtime_arn = _ready_runtime(ctx)
    session = "sim2real-rtcmd-" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    flag = f"/tmp/flag-{uuid.uuid4().hex[:12]}"
    touch = f"/bin/sh -c 'touch {flag}'"
    probe = f"test -e {flag}"

    assert _stop_event(_send(data, runtime_arn, session, probe, 30)) == {"exitCode": 1, "status": "COMPLETED"}, (
        f"{flag} existed before any command created it")
    for timeout_s in (0, 3601):
        got = _error(lambda t=timeout_s: _send(data, runtime_arn, session, touch, t))
        assert got == ("ValidationException",
                       f"Command timeout must be between 1 and 3600 seconds. Provided: {timeout_s}"), (
            f"timeout {timeout_s} was answered {got!r}")
    stop = _stop_event(_send(data, runtime_arn, session, probe, 30))
    assert stop == {"exitCode": 1, "status": "COMPLETED"}, (
        f"a refused command still ran: test -e on its file ended {stop!r}")

    stop = _stop_event(_send(data, runtime_arn, session, touch, 1))
    assert stop == {"exitCode": 0, "status": "COMPLETED"}, f"timeout 1 ended {stop!r}"
    stop = _stop_event(_send(data, runtime_arn, session, probe, 3600))
    assert stop == {"exitCode": 0, "status": "COMPLETED"}, (
        f"with timeout 3600 the accepted command's file test ended {stop!r}")

    big = f"/tmp/long-{uuid.uuid4().hex[:12]}"
    big_probe = f"test -e {big}"

    def padded(length: int) -> str:
        """A shell command of exactly ``length`` characters that creates ``big``."""
        head, tail = f"/bin/sh -c 'touch {big}; : ", "'"
        return head + "x" * (length - len(head) - len(tail)) + tail

    got = _error(lambda: _send(data, runtime_arn, session, padded(65537), 30))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'body.command' failed to satisfy "
                   "constraint: Member must have length less than or equal to 65536"), (
        f"a 65537-character command was answered {got!r}")
    stop = _stop_event(_send(data, runtime_arn, session, big_probe, 30))
    assert stop == {"exitCode": 1, "status": "COMPLETED"}, (
        f"the refused 65537-character command still ran: test -e on its file ended {stop!r}")
    stop = _stop_event(_send(data, runtime_arn, session, padded(65536), 30))
    assert stop == {"exitCode": 0, "status": "COMPLETED"}, f"a 65536-character command ended {stop!r}"
    stop = _stop_event(_send(data, runtime_arn, session, big_probe, 30))
    assert stop == {"exitCode": 0, "status": "COMPLETED"}, (
        f"the accepted 65536-character command did not create its file: test -e ended {stop!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
