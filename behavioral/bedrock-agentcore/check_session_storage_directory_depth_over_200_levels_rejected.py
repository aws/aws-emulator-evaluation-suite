"""session-storage-directory-depth-over-200-levels-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-storage-directory-depth-over-200-levels-rejected"
GROUP = "runtime-session-storage"
SERVICES = ["bedrock-agentcore"]

_MOUNT = "/mnt/ws"
#: The documented deepest nesting of directories under the session storage mount.
_DEPTH = 200
_STREAM = "application/vnd.amazon.eventstream"

#: The agent answers its health probe and every invocation with an empty object.
_AGENT = """\
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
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


def _drop_log_group(logs, name: str) -> None:
    """Delete the runtime's log group until three reads in a row no longer list it."""
    deadline, clean = time.monotonic() + 40, 0
    while clean < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for 40 s")
            time.sleep(2)


def _runtime_gone(control, runtime_id: str, budget_s: float) -> bool:
    """Poll the runtime until a read no longer finds it; False if it is still there at the end."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            control.get_agent_runtime(agentRuntimeId=runtime_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        if time.monotonic() > deadline:
            return False
        time.sleep(2)


def _after_runtime(control, held: dict, undo):
    """Run ``undo`` only once the runtime in ``held`` is gone, so nothing it uses goes first."""

    def guarded() -> None:
        if "id" in held and not _runtime_gone(control, held["id"], 0):
            raise AssertionError("kept a dependency of a runtime that is still deleting")
        undo()

    return guarded


def _package_bucket(ctx, s3, control, held: dict) -> str:
    """A bucket of this check's own holding the zipped agent; emptied and deleted at cleanup."""
    bucket = ("sim2real-ss-depth-" + uuid.uuid4().hex[:16])[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _purge() -> None:
        for listed in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=listed["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_after_runtime(control, held, _purge), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _AGENT)
    s3.put_object(Bucket=bucket, Key="code/agent.zip", Body=blob.getvalue())
    return bucket


def _runtime_role(ctx, iam, bucket: str, control, held: dict) -> str:
    """The role AgentCore assumes to read the package and write the runtime's logs."""
    name = ("sim2real-ss-depth-" + uuid.uuid4().hex[:16])[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(_after_runtime(control, held, lambda: iam.delete_role(RoleName=name)),
                             "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/code/*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="runtime", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(_after_runtime(
        control, held, lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime")),
        "NoSuchEntity"))
    return arn


def _storage_runtime(ctx, control, held: dict) -> str:
    """The ARN of a READY code-package runtime with session storage at the mount path."""
    s3, iam, logs = ctx.client("s3"), ctx.client("iam"), ctx.client("logs")
    bucket = _package_bucket(ctx, s3, control, held)
    role_arn = _runtime_role(ctx, iam, bucket, control, held)
    name = "sim2real_ssdepth_" + uuid.uuid4().hex[:10]
    made = None
    for attempt in range(8):
        try:
            made = control.create_agent_runtime(
                agentRuntimeName=name, roleArn=role_arn,
                agentRuntimeArtifact={"codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": "code/agent.zip"}},
                    "runtime": "PYTHON_3_13", "entryPoint": ["main.py"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                filesystemConfigurations=[{"sessionStorage": {"mountPath": _MOUNT}}],
                tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role IAM has not propagated yet is refused as invalid.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    runtime_id = made["agentRuntimeId"]
    held["id"] = runtime_id
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"))

    def _remove() -> None:
        try:
            status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status != "DELETING":
            control.delete_agent_runtime(agentRuntimeId=runtime_id)
        if not _runtime_gone(control, runtime_id, 40):
            raise AssertionError("runtime still deleting 40 s after its delete")

    ctx.on_cleanup(_remove)
    deadline = time.monotonic() + 420
    status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2)
        status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
    assert status == "READY", f"the runtime settled in {status!r}, expected 'READY'"
    return made["agentRuntimeArn"]


def _retire(ctx, control, data, runtime_arn: str, runtime_id: str, session: str) -> None:
    """Stop the session, delete the runtime and wait until a read answers ResourceNotFound."""
    data.stop_runtime_session(agentRuntimeArn=runtime_arn, runtimeSessionId=session)
    control.delete_agent_runtime(agentRuntimeId=runtime_id)
    budget = min(720.0, max(0.0, (ctx.time_left() or 720.0) - 90.0))
    assert _runtime_gone(control, runtime_id, budget), (
        f"the runtime was still readable {budget:.0f} s after its delete")


def _run(data, runtime_arn: str, session: str, command: str) -> tuple:
    """(stdout, stderr, contentStop) of one shell command in the session."""
    resp = data.invoke_agent_runtime_command(
        agentRuntimeArn=runtime_arn, runtimeSessionId=session, contentType="application/json",
        accept=_STREAM, body={"command": f"/bin/sh -c '{command}'", "timeout": 60})
    out, err, stop = [], [], None
    for event in resp["stream"]:
        assert set(event) == {"chunk"}, f"the command stream carried {event!r}"
        chunk = event["chunk"]
        if "contentDelta" in chunk:
            out.append(chunk["contentDelta"].get("stdout", ""))
            err.append(chunk["contentDelta"].get("stderr", ""))
        if "contentStop" in chunk:
            stop = chunk["contentStop"]
    assert stop is not None, "the command stream ended without contentStop"
    return "".join(out), "".join(err), stop


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Session storage holds directories nested 200 levels deep and refuses a 201st level, which the
    session's own /tmp still creates, so the bound belongs to the session storage mount.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    control, data = ctx.client("bedrock-agentcore-control"), ctx.client("bedrock-agentcore")
    held: dict = {}
    runtime_arn = _storage_runtime(ctx, control, held)
    session = "sim2real-ssdepth-" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    deepest = "/".join(["n"] * _DEPTH)
    done = ("", "", {"exitCode": 0, "status": "COMPLETED"})

    made = _run(data, runtime_arn, session, f"mkdir -p {_MOUNT}/{deepest}")
    assert made == done, f"mkdir -p of {_DEPTH} levels under the mount ended {made!r}"
    refused = _run(data, runtime_arn, session, f"mkdir {_MOUNT}/{deepest}/n")
    out, err, stop = refused
    assert out == "" and "No space left on device" in err and stop["status"] == "COMPLETED" and (
        stop["exitCode"] != 0), (
        f"mkdir of level {_DEPTH + 1} under the mount ended {refused!r}, expected a non-zero exit "
        "with 'No space left on device' on stderr")

    probe = _run(data, runtime_arn, session, f"test -d {_MOUNT}/{deepest} && test ! -e {_MOUNT}/{deepest}/n")
    assert probe == done, f"level {_DEPTH} is not there or level {_DEPTH + 1} is: the test ended {probe!r}"
    local = _run(data, runtime_arn, session, f"mkdir -p /tmp/{deepest}/n && test -d /tmp/{deepest}/n")
    assert local == done, f"mkdir -p of {_DEPTH + 1} levels under /tmp ended {local!r}"

    _retire(ctx, control, data, runtime_arn, held["id"], session)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
