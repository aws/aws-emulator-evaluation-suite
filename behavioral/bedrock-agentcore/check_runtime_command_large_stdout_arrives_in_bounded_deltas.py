"""runtime-command-large-stdout-arrives-in-bounded-deltas."""
from __future__ import annotations

import io
import json
import math
from collections import Counter
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-command-large-stdout-arrives-in-bounded-deltas"
GROUP = "runtime-command"
SERVICES = ["bedrock-agentcore"]

_DELTA_MAX_BYTES = 64 * 1024
_DOUBLINGS = 13

#: An agent that only answers its health check; the command channel is what is exercised.
_SERVER = """\
from http.server import BaseHTTPRequestHandler, HTTPServer


class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Health).serve_forever()
"""


def _guarded(remove, *gone: str):
    """Cleanup that runs ``remove()`` and tolerates only the codes meaning it is already gone."""

    def call() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drain_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; it can reappear after a flush."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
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
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"runtime log group kept returning for {budget_s:.0f} s")
            time.sleep(2)


def _package_bucket(ctx) -> str:
    """A private bucket holding the zipped agent; emptied and removed at cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rtchunk").lower()[:63]
    create = {"Bucket": bucket}
    # us-east-1 buckets take no LocationConstraint; every other Region needs its own.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def wipe() -> None:
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_guarded(wipe, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("server.py", _SERVER)
    s3.put_object(Bucket=bucket, Key="pkg/server.zip", Body=blob.getvalue())
    return bucket


def _runtime_role(ctx, bucket: str) -> str:
    """The execution role: read the package, write the runtime's own logs, nothing else."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rtchunk-role")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/pkg/*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="runtime-grants", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime-grants"),
                            "NoSuchEntity"))
    return arn


def _started_runtime(ctx) -> str:
    """A READY code-package runtime of this check's own; returns its ARN."""
    control = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    bucket = _package_bucket(ctx)
    role_arn = _runtime_role(ctx, bucket)
    name = "sim2real_rtchunk_" + uuid.uuid4().hex[:10]
    made = None
    for attempt in range(8):
        try:
            made = control.create_agent_runtime(
                agentRuntimeName=name, roleArn=role_arn,
                agentRuntimeArtifact={"codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": "pkg/server.zip"}},
                    "runtime": "PYTHON_3_13", "entryPoint": ["server.py"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # The new role is refused as invalid until IAM has propagated it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    runtime_id = made["agentRuntimeId"]
    ctx.on_cleanup(lambda: _drain_log_group(
        logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"))

    def remove_runtime() -> None:
        control.delete_agent_runtime(agentRuntimeId=runtime_id)
        until = time.monotonic() + 300
        while True:
            try:
                control.get_agent_runtime(agentRuntimeId=runtime_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > until:
                raise AssertionError("the agent runtime still reads back 300 s after its delete")
            time.sleep(2)

    ctx.on_cleanup(_guarded(remove_runtime, "ResourceNotFoundException"))
    until = time.monotonic() + min(600.0, ctx.time_left() - 120)
    status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
    while status == "CREATING" and time.monotonic() < until:
        time.sleep(2)
        status = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
    assert status == "READY", f"the agent runtime settled in {status!r}, expected 'READY'"
    return made["agentRuntimeArn"]


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One 256 KB write to stdout streams as several contentDelta events of at most 64 KB each,
    together carrying every byte written, and the command then stops COMPLETED with exit code 0.
    """
    data = ctx.client("bedrock-agentcore")
    runtime_arn = _started_runtime(ctx)
    session = "sim2real-rtchunk-" + uuid.uuid4().hex + uuid.uuid4().hex[:6]
    marker = uuid.uuid4().hex

    # One printf of a string doubled in the shell: a single large write, built-ins only.
    script = (f"s={marker}; i=0; while [ $i -lt {_DOUBLINGS} ]; do s=\"$s$s\"; i=$((i+1)); done; "
              "printf %s \"$s\"")
    expected = marker * (2 ** _DOUBLINGS)

    reply = data.invoke_agent_runtime_command(
        agentRuntimeArn=runtime_arn, runtimeSessionId=session, contentType="application/json",
        accept="application/vnd.amazon.eventstream",
        body={"command": f"/bin/sh -c '{script}'", "timeout": 120})
    events = []
    for event in reply["stream"]:
        assert list(event) == ["chunk"], f"the stream carried a non-chunk event: {sorted(event)!r}"
        (kind, payload), = event["chunk"].items()
        events.append((kind, payload))

    kinds = [k for k, _ in events]
    assert kinds[0] == "contentStart" and kinds[-1] == "contentStop", (
        f"the stream opened with {kinds[0]!r} and closed with {kinds[-1]!r}")
    assert set(kinds[1:-1]) == {"contentDelta"}, f"between start and stop came {set(kinds[1:-1])!r}"
    pieces = [p["stdout"] for k, p in events if k == "contentDelta" and p.get("stdout")]
    sizes = [len(piece.encode("utf-8")) for piece in pieces]
    assert max(sizes) <= _DELTA_MAX_BYTES, (
        f"a contentDelta carried {max(sizes)} bytes of stdout, over {_DELTA_MAX_BYTES}")
    floor = math.ceil(len(expected) / _DELTA_MAX_BYTES)
    assert len(pieces) >= floor, (
        f"{len(expected)} bytes of stdout came in {len(pieces)} deltas, fewer than {floor}")
    joined = "".join(pieces)
    assert len(joined) == len(expected), (
        f"the deltas carried {len(joined)} bytes of stdout in all, expected {len(expected)}")
    assert Counter(joined) == Counter(expected), (
        f"the deltas carried characters {sorted(set(joined))!r}, expected only those of the marker")
    stderr = "".join(p.get("stderr", "") for k, p in events if k == "contentDelta")
    assert stderr == "", f"the command wrote {len(stderr)} characters to stderr"
    assert events[-1][1] == {"exitCode": 0, "status": "COMPLETED"}, (
        f"contentStop was {events[-1][1]!r}, expected exit code 0 and COMPLETED")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
