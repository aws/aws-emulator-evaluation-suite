"""runtime-command-stream-orders-events-and-reports-exit-status."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-command-stream-orders-events-and-reports-exit-status"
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


def _run_command(data, runtime_arn: str, session: str, command: str, timeout_s: int) -> list:
    """The ordered (kind, payload) chunk events of one command; a stream error event raises."""
    resp = data.invoke_agent_runtime_command(
        agentRuntimeArn=runtime_arn, runtimeSessionId=session, contentType="application/json",
        accept=_EVENTSTREAM, body={"command": command, "timeout": timeout_s})
    assert resp["contentType"] == _EVENTSTREAM, f"response content type was {resp['contentType']!r}"
    events = []
    for event in resp["stream"]:
        assert set(event) == {"chunk"}, f"the stream carried a non-chunk event {event!r}"
        (kind, payload), = event["chunk"].items()
        events.append((kind, payload))
    return events


def _split(events: list) -> tuple:
    """(stdout, stderr, stop payload) of a command whose stream starts and stops exactly once."""
    kinds = [kind for kind, _ in events]
    assert kinds[0] == "contentStart" and kinds[-1] == "contentStop", f"event order was {kinds!r}"
    assert set(kinds[1:-1]) <= {"contentDelta"}, f"events between start and stop were {kinds[1:-1]!r}"
    stdout = "".join(p.get("stdout", "") for k, p in events if k == "contentDelta")
    stderr = "".join(p.get("stderr", "") for k, p in events if k == "contentDelta")
    return stdout, stderr, events[-1][1]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A runtime command streams contentStart, its stdout and stderr apart, then contentStop with the
    real exit code; its words are run without a shell, and one that outlives its timeout stops TIMED_OUT.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-execute-command.html
    """
    data = ctx.client("bedrock-agentcore")
    runtime_arn = _ready_runtime(ctx)
    session = "sim2real-rtcmd-" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    marker = uuid.uuid4().hex[:12]
    exit_code = 3 + int(marker[:2], 16) % 90

    script = f"printf out-{marker}; printf err-{marker} >&2; exit {exit_code}"
    out, err, stop = _split(_run_command(data, runtime_arn, session, f"/bin/sh -c '{script}'", 60))
    assert out == f"out-{marker}", f"stdout carried {out!r}, expected 'out-{marker}'"
    assert err == f"err-{marker}", f"stderr carried {err!r}, expected 'err-{marker}'"
    assert stop == {"exitCode": exit_code, "status": "COMPLETED"}, (
        f"contentStop was {stop!r}, expected exitCode {exit_code} and status COMPLETED")

    literal = f"echo $HOME;{marker}"
    out, err, stop = _split(_run_command(data, runtime_arn, session, literal, 60))
    assert (out, err) == (f"$HOME;{marker}\n", ""), (
        f"a command without a shell printed stdout {out!r} and stderr {err!r}; expected its "
        f"argument verbatim, '$HOME;{marker}' and a newline")
    assert stop == {"exitCode": 0, "status": "COMPLETED"}, f"the echo stopped with {stop!r}"

    out, err, stop = _split(_run_command(data, runtime_arn, session,
                                         f"/bin/sh -c 'sleep 8; echo late-{marker}'", 1))
    assert stop == {"exitCode": -1, "status": "TIMED_OUT"}, (
        f"a command past its 1 s timeout stopped with {stop!r}, expected exitCode -1 and status TIMED_OUT")
    assert f"late-{marker}" not in out, f"the timed-out command still printed {out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
