"""runtime-command-empty-command-rejected-one-character-runs."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-command-empty-command-rejected-one-character-runs"
GROUP = "runtime-command"
SERVICES = ["bedrock-agentcore"]

_STREAM_TYPE = "application/vnd.amazon.eventstream"

#: The agent's whole program: a health probe on GET /ping and a JSON echo on POST /invocations.
_MAIN_PY = '''\
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def _reply(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ping":
            self._reply(200, {"status": "Healthy"})
        else:
            self._reply(404, {})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self._reply(200, {"received": len(self.rfile.read(size))})

    def log_message(self, *_):
        return


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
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
    """Delete ``name`` until ``reads`` reads in a row find it absent; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package_bucket(ctx) -> tuple:
    """A private bucket holding the zipped agent; returns (bucket, key). Emptied and deleted at cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-emptycmd").lower()[:63]
    key = "agent/package.zip"
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def _drop_bucket() -> None:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for item in listed:
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _MAIN_PY)
    s3.put_object(Bucket=bucket, Key=key, Body=buf.getvalue())
    return bucket, key


def _runtime_role(ctx, bucket: str, key: str) -> str:
    """An execution role limited to reading the package and writing the runtime's own log groups."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-emptycmd-role")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    log_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{key}"},
        {"Effect": "Allow", "Resource": log_arn,
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="package-and-logs",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="package-and-logs"), "NoSuchEntity"))
    return role_arn


def _ready_runtime(ctx) -> str:
    """Create the code-package runtime, wait for it to be READY and return its ARN."""
    control = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    bucket, key = _package_bucket(ctx)
    role_arn = _runtime_role(ctx, bucket, key)
    runtime_name = "sim2real_emptycmd_" + uuid.uuid4().hex[:10]
    artifact = {"codeConfiguration": {"code": {"s3": {"bucket": bucket, "prefix": key}},
                                      "runtime": "PYTHON_3_13", "entryPoint": ["main.py"]}}
    created = None
    for attempt in range(1, 9):
        try:
            created = control.create_agent_runtime(
                agentRuntimeName=runtime_name, roleArn=role_arn, agentRuntimeArtifact=artifact,
                networkConfiguration={"networkMode": "PUBLIC"}, tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # The service cannot assume a role IAM has not finished propagating yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 15))
    runtime_id = created["agentRuntimeId"]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"))

    def _delete_runtime() -> None:
        control.delete_agent_runtime(agentRuntimeId=runtime_id)
        stop_at = time.monotonic() + 300
        while time.monotonic() < stop_at:
            try:
                control.get_agent_runtime(agentRuntimeId=runtime_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("the runtime was still readable 300 s after its delete")

    ctx.on_cleanup(_teardown(_delete_runtime, "ResourceNotFoundException"))
    stop_at = time.monotonic() + 600
    while True:
        status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
        if status != "CREATING" or time.monotonic() > stop_at:
            break
        time.sleep(2)
    assert status == "READY", f"the runtime ended in {status!r}, expected 'READY'"
    return created["agentRuntimeArn"]


def _run_command(client, runtime_arn: str, session: str, command: str) -> tuple:
    """Run ``command``; return (stdout, stderr, contentStop) from the stream that closes it."""
    resp = client.invoke_agent_runtime_command(
        agentRuntimeArn=runtime_arn, runtimeSessionId=session, contentType="application/json",
        accept=_STREAM_TYPE, body={"command": command, "timeout": 60})
    events = [e["chunk"] for e in resp["stream"] if "chunk" in e]
    assert events, "the command's stream carried no chunk events"
    last = events[-1]
    assert "contentStop" in last, f"the stream's last chunk was {sorted(last)!r}, not contentStop"
    deltas = [e["contentDelta"] for e in events if "contentDelta" in e]
    stdout = "".join(d.get("stdout", "") for d in deltas)
    stderr = "".join(d.get("stderr", "") for d in deltas)
    return stdout, stderr, last["contentStop"]


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the command was accepted, expected a refusal: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A runtime session refuses an empty command, below the one-character minimum, while a
    one-character command in the same session passes validation and runs to a reported exit status.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-execute-command.html
    """
    client = ctx.client("bedrock-agentcore")
    # Client-side validation is off so the length refusal comes from the service.
    raw = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))
    runtime_arn = _ready_runtime(ctx)
    session = f"sim2real-emptycmd-{uuid.uuid4()}"

    token = uuid.uuid4().hex[:12]
    out, err, stop = _run_command(client, runtime_arn, session, f"echo before-{token}")
    assert (out, stop) == (f"before-{token}\n", {"exitCode": 0, "status": "COMPLETED"}), (
        f"the control echo gave stdout {out!r} and stop {stop!r}")

    # ':' names no executable on the session's PATH: it passes validation, runs and exits 1.
    out, err, stop = _run_command(client, runtime_arn, session, ":")
    assert (out, bool(err), stop) == ("", True, {"exitCode": 1, "status": "COMPLETED"}), (
        f"the one-character command ':' gave stdout {out!r}, stderr {err[-200:]!r}, stop {stop!r}")

    got = _refusal(lambda: raw.invoke_agent_runtime_command(
        agentRuntimeArn=runtime_arn, runtimeSessionId=session, contentType="application/json",
        accept=_STREAM_TYPE, body={"command": "", "timeout": 60}))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'body.command' failed to satisfy "
                   "constraint: Member must have length greater than or equal to 1"), (
        f"an empty command was answered {got!r}")

    out, err, stop = _run_command(client, runtime_arn, session, f"echo after-{token}")
    assert (out, stop) == (f"after-{token}\n", {"exitCode": 0, "status": "COMPLETED"}), (
        f"after the refusal the session's echo gave stdout {out!r} and stop {stop!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
