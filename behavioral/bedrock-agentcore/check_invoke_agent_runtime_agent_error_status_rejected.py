"""invoke-agent-runtime-agent-error-status-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-agent-runtime-agent-error-status-rejected"
GROUP = "data-plane"
SERVICES = ["bedrock-agentcore"]

# The agent answers 422 when the payload lacks "input", and echoes the input with 200 otherwise.
_AGENT = '''\
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Agent(BaseHTTPRequestHandler):
    def _reply(self, status, doc):
        raw = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/ping":
            self._reply(200, {"status": "Healthy"})
        else:
            self._reply(404, {"detail": "no such route"})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        try:
            doc = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            doc = {}
        if "input" not in doc:
            self._reply(422, {"detail": "field input is required"})
        else:
            self._reply(200, {"echo": doc["input"], "length": len(doc["input"])})

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
'''


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _gone_ok(undo, *codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _empty_bucket_then_delete(s3, bucket):
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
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


def _delete_runtime_and_wait(control, runtime_id, budget_s=600.0):
    """Delete the runtime, then wait until it is gone so its role and code bucket outlive it."""
    for attempt in range(10):
        try:
            control.delete_agent_runtime(agentRuntimeId=runtime_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
            time.sleep(min(3 * (attempt + 1), 15))
    deadline, pause = time.monotonic() + budget_s, 1.0
    while time.monotonic() < deadline:
        try:
            control.get_agent_runtime(agentRuntimeId=runtime_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError(f"agent runtime still present {budget_s} s after its delete")


def _create_runtime(control, name, bucket, key, role_arn):
    """A new role's trust is eventually consistent; retry only the role refusal, at most 10 times."""
    for attempt in range(10):
        try:
            return control.create_agent_runtime(
                agentRuntimeName=name,
                agentRuntimeArtifact={
                    "codeConfiguration": {
                        "code": {"s3": {"bucket": bucket, "prefix": key}},
                        "runtime": "PYTHON_3_13",
                        "entryPoint": ["agent.py"],
                    }
                },
                roleArn=role_arn,
                protocolConfiguration={"serverProtocol": "HTTP"},
                networkConfiguration={"networkMode": "PUBLIC"},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower():
                raise
            time.sleep(min(5 * (attempt + 1), 20))
    raise AssertionError("CreateAgentRuntime kept refusing the new role after 10 attempts")


def _invoke(data, arn, payload):
    return data.invoke_agent_runtime(
        agentRuntimeArn=arn,
        runtimeSessionId=f"sim2real-agent-status-{uuid.uuid4().hex}",
        contentType="application/json",
        accept="application/json",
        payload=json.dumps(payload).encode(),
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """When the hosted agent answers its invocation with HTTP 422, InvokeAgentRuntime refuses with
    RuntimeClientError naming that status; the same agent's 200 answer comes back as the response.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    bucket = ctx.unique_name("sim2real-agent-status").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    key = "agent/code.zip"
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent.py", _AGENT)
    s3.put_object(Bucket=bucket, Key=key, Body=archive.getvalue())

    role_name = ctx.unique_name("sim2real-agent-status")[:64]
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
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*",
            },
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{key}"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="agent-runtime", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(
        _gone_ok(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="agent-runtime"), "NoSuchEntity")
    )

    runtime_name = "".join(c for c in ctx.unique_name("sim2realagentstatus") if c.isalnum())[:48]
    created = _create_runtime(control, runtime_name, bucket, key, role_arn)
    runtime_id = created["agentRuntimeId"]
    runtime_arn = created["agentRuntimeArn"]
    # Registered before the runtime's delete so it runs after the runtime is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"))
    ctx.on_cleanup(lambda: _delete_runtime_and_wait(control, runtime_id))

    ready_deadline_s = 360.0
    deadline = time.monotonic() + _budget_s(ctx, ready_deadline_s, 300)
    status, pause = None, 1.0
    while time.monotonic() < deadline:
        status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
        if status != "CREATING":
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    assert status == "READY", f"agent runtime should reach READY, got {status!r}"

    # Positive control: a payload carrying "input" reaches the agent, whose 200 answer is relayed.
    word = uuid.uuid4().hex[:12]
    first_session_wait_s = 120.0
    deadline, pause, answer = time.monotonic() + first_session_wait_s, 1.0, None
    while answer is None:
        try:
            answer = _invoke(data, runtime_arn, {"input": word})
        except ClientError as exc:
            # A freshly READY runtime can still be starting its first session.
            if exc.response["Error"]["Code"] != "RuntimeClientError" or time.monotonic() > deadline:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    assert answer["statusCode"] == 200, f"the agent's 200 should come back as statusCode 200, got {answer['statusCode']!r}"
    echoed = json.loads(answer["response"].read())
    assert echoed == {"echo": word, "length": 12}, f"the agent's own answer should come back, got {echoed!r}"

    # The one change: the payload omits "input", so the agent itself answers 422.
    refused = _refusal(lambda: _invoke(data, runtime_arn, {"prompt": word}))
    expected = (
        "RuntimeClientError",
        "Received error (422) from runtime. Please check your CloudWatch logs for more information.",
    )
    assert refused == expected, f"an agent's 422 should surface as {expected!r}, got {refused!r}"

    # The refusal left the runtime serving: the identical well-formed call still succeeds.
    again = _invoke(data, runtime_arn, {"input": word + "x"})
    assert again["statusCode"] == 200, f"the runtime should keep serving after a 422, got {again['statusCode']!r}"
    assert json.loads(again["response"].read()) == {"echo": word + "x", "length": 13}, (
        "the second well-formed call should echo its own input"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
