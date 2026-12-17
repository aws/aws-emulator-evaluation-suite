"""runtime-command-session-id-length-bounds-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-command-session-id-length-bounds-rejected"
GROUP = "runtime-command"
SERVICES = ["bedrock-agentcore"]

_STREAM_TYPE = "application/vnd.amazon.eventstream"

#: Serves the runtime contract on port 8080: GET /ping is healthy, POST /invocations echoes {}.
_SERVER = '''\
import http.server


class Handler(http.server.BaseHTTPRequestHandler):
    def _reply(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._reply(200 if self.path == "/ping" else 404, b'{"status": "Healthy"}')

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self._reply(200, b"{}")

    def log_message(self, *_):
        return


http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
'''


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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _package_bucket(ctx, s3) -> tuple[str, str]:
    """(bucket, key) of a zip holding the server; the bucket is emptied and deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-sidlen").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def _drop() -> None:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for item in listed:
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("server.py", _SERVER)
    key = "code/server.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=blob.getvalue())
    return bucket, key


def _runtime_role(ctx, iam, bucket: str) -> str:
    """A role the runtime assumes to read its package and write its own logs."""
    name = ctx.unique_name("sim2real-sidlen-role")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/code/*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="runtime", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime"),
                             "NoSuchEntity"))
    return arn


def _runtime(ctx) -> str:
    """The ARN of a READY code-package runtime this check owns."""
    s3, iam, logs = ctx.client("s3"), ctx.client("iam"), ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    bucket, key = _package_bucket(ctx, s3)
    role_arn = _runtime_role(ctx, iam, bucket)
    name = "sim2real_sidlen_" + uuid.uuid4().hex[:10]
    made = None
    for attempt in range(8):
        try:
            made = control.create_agent_runtime(
                agentRuntimeName=name, roleArn=role_arn,
                agentRuntimeArtifact={"codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": key}},
                    "runtime": "PYTHON_3_13", "entryPoint": ["server.py"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # The new role is not yet assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    runtime_id = made["agentRuntimeId"]
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", runtime_id), (
        f"CreateAgentRuntime returned a {len(runtime_id)}-character runtime id not of the form <name>-<10 chars>")
    arn = made["agentRuntimeArn"]
    assert arn == f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/{runtime_id}", (
        "CreateAgentRuntime returned a runtime ARN that is not this Region, account and runtime id")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"))

    def _remove() -> None:
        control.delete_agent_runtime(agentRuntimeId=runtime_id)
        until = time.monotonic() + 300
        while time.monotonic() < until:
            try:
                control.get_agent_runtime(agentRuntimeId=runtime_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("the runtime was still readable 300 s after its delete")

    ctx.on_cleanup(_teardown(_remove, "ResourceNotFoundException"))
    until = time.monotonic() + 600
    status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
    while status == "CREATING" and time.monotonic() < until:
        time.sleep(2)
        status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
    assert status == "READY", f"the runtime ended in status {status!r}, expected 'READY'"
    return arn


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an accepted call raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the command was accepted where a refusal was expected: {got!r}")


def _exit_of(data, arn: str, session: str, command: str) -> dict:
    """The contentStop chunk ending one command's stream."""
    resp = data.invoke_agent_runtime_command(
        agentRuntimeArn=arn, runtimeSessionId=session, contentType="application/json",
        accept=_STREAM_TYPE, body={"command": command, "timeout": 60})
    chunks = [ev["chunk"] for ev in resp["stream"] if "chunk" in ev]
    assert chunks and "contentStop" in chunks[-1], f"the stream did not end in contentStop: {chunks[-1:]!r}"
    return chunks[-1]["contentStop"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InvokeAgentRuntimeCommand answers a runtime session id of 32 or 257 characters with a
    ValidationException naming the length bound, while ids of exactly 33 and 256 characters run
    commands whose effect a later command in the same session reads.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_InvokeAgentRuntimeCommand.html
    """
    data = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))
    arn = _runtime(ctx)
    marker = f"/tmp/sid-{uuid.uuid4().hex[:16]}"
    make = f"/bin/sh -c 'touch {marker}'"
    look = f"test -e {marker}"
    stem = "s" + uuid.uuid4().hex[:31]
    assert len(stem) == 32, f"the base session id has {len(stem)} characters, expected 32"

    for session in (stem + "a", stem + "b" * 224):
        size = len(session)
        stop = _exit_of(data, arn, session, look)
        assert stop == {"exitCode": 1, "status": "COMPLETED"}, (
            f"in a fresh {size}-character session the marker test ended {stop!r}, expected exit 1")
        stop = _exit_of(data, arn, session, make)
        assert stop == {"exitCode": 0, "status": "COMPLETED"}, (
            f"a {size}-character session id ran the touch command to {stop!r}")
        stop = _exit_of(data, arn, session, look)
        assert stop == {"exitCode": 0, "status": "COMPLETED"}, (
            f"after the touch in a {size}-character session the marker test ended {stop!r}")

    short = _refusal(lambda: _exit_of(data, arn, stem, make))
    assert short == ("ValidationException",
                     "1 validation error detected: Value at 'runtimeSessionId' failed to satisfy "
                     "constraint: Member must have length greater than or equal to 33"), (
        f"a 32-character session id was answered {short!r}")
    long_id = stem + "c" * 225
    assert len(long_id) == 257, f"the long session id has {len(long_id)} characters"
    long_ = _refusal(lambda: _exit_of(data, arn, long_id, make))
    assert long_ == ("ValidationException",
                     "1 validation error detected: Value at 'runtimeSessionId' failed to satisfy "
                     "constraint: Member must have length less than or equal to 256"), (
        f"a 257-character session id was answered {long_!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
