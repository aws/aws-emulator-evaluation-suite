"""runtime-session-keeps-its-code-build-across-update-until-stopped."""

from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-session-keeps-its-code-build-across-update-until-stopped"
GROUP = "session-code-pinning"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "s3"]

# The agent answers every POST with the build label baked into its own source, so the answer names
# the code package the serving microVM was started from.
_AGENT_SOURCE = """\
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

BUILD = "{build}"


class Agent(BaseHTTPRequestHandler):
    def _send(self, status, doc):
        raw = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/ping":
            self._send(200, {{"status": "Healthy"}})
        else:
            self._send(404, {{}})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._send(200, {{"build": BUILD}})

    def log_message(self, *args):
        return


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _undo(fn, *gone_codes):
    """A cleanup callable: run ``fn``; only the named not-found codes count as already gone."""

    def _go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _within(ctx, cap_s):
    """The seconds a wait may use: ``cap_s`` or what the runner has left, less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _await(ctx, probe, what, cap_s):
    """Poll ``probe()`` until its first item is truthy; fail naming ``what`` and the last read."""
    limit = time.monotonic() + _within(ctx, cap_s)
    pause = 1.0
    while True:
        done, last = probe()
        if done:
            return last
        if time.monotonic() >= limit:
            raise AssertionError(f"{what} did not happen in time; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _package(build):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent.py", _AGENT_SOURCE.format(build=build))
    return archive.getvalue()


def _code_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-pin-").lower()[:63]
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=item["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _runtime_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-xsvc-pin-")[:64]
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
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": (
                    f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*"
                ),
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="agent-code", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent-code"), "NoSuchEntity")
    )
    return arn


def _artifact(bucket, key):
    return {
        "codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key}},
            "runtime": "PYTHON_3_13",
            "entryPoint": ["agent.py"],
        }
    }


def _settled(ctx, control, runtime_id, cap_s=900.0):
    def _probe():
        got = control.get_agent_runtime(agentRuntimeId=runtime_id)
        return got["status"] not in ("CREATING", "UPDATING"), got

    return _await(ctx, _probe, "runtime leaving CREATING/UPDATING", cap_s)


def _remove_runtime(ctx, control, runtime_id):
    """Delete once settled, then wait until the runtime is gone so its role and code go after it."""
    try:
        # A runtime already DELETING needs no second delete, only the wait below.
        if _settled(ctx, control, runtime_id)["status"] != "DELETING":
            control.delete_agent_runtime(agentRuntimeId=runtime_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def _gone():
        try:
            got = control.get_agent_runtime(agentRuntimeId=runtime_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True, "gone"
            raise
        return False, got["status"]

    _await(ctx, _gone, "DeleteAgentRuntime finishing", 600.0)


def _reap_logs(ctx, logs, group):
    """Delete the runtime's log group until three reads in a row find it absent."""
    limit = time.monotonic() + _within(ctx, 120.0)
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            _undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() >= limit:
                raise AssertionError(f"log group {group} kept coming back after deletes")
            time.sleep(2.0)


def _build_seen(data, runtime_arn, session_id):
    """Invoke once on ``session_id`` and return the build label the agent answered with."""
    pause = 1.0
    for attempt in range(10):
        try:
            answer = data.invoke_agent_runtime(
                agentRuntimeArn=runtime_arn,
                runtimeSessionId=session_id,
                contentType="application/json",
                accept="application/json",
                payload=b'{"ask": "build"}',
            )
        except ClientError as exc:
            # A session that is being provisioned or torn down answers a retryable 409.
            if exc.response["Error"]["Code"] != "RetryableConflictException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
            continue
        return json.loads(answer["response"].read())["build"]
    raise AssertionError("unreachable")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """After UpdateAgentRuntime swaps in a new S3 code package, a live session keeps answering from
    the package it started with, a new session runs the new one, and a stopped session restarts on it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-troubleshooting.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    bucket = _code_bucket(ctx, s3)
    first_key, second_key = "agents/first.zip", "agents/second.zip"
    s3.put_object(Bucket=bucket, Key=first_key, Body=_package("first-build"))
    s3.put_object(Bucket=bucket, Key=second_key, Body=_package("second-build"))
    role_arn = _runtime_role(ctx, iam, bucket)

    name = "sim2real_pin_" + uuid.uuid4().hex[:24]
    created = None
    pause = 2.0
    for attempt in range(10):
        try:
            created = control.create_agent_runtime(
                agentRuntimeName=name,
                agentRuntimeArtifact=_artifact(bucket, first_key),
                roleArn=role_arn,
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago is refused until IAM makes it assumable.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    runtime_id = created["agentRuntimeId"]
    runtime_arn = created["agentRuntimeArn"]
    ctx.on_cleanup(
        lambda: _reap_logs(ctx, logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT")
    )
    ctx.on_cleanup(lambda: _remove_runtime(ctx, control, runtime_id))
    first = _settled(ctx, control, runtime_id)
    assert first["status"] == "READY", f"runtime settled {first['status']!r}, expected READY"

    held = "sim2real-held-" + uuid.uuid4().hex
    got = _build_seen(data, runtime_arn, held)
    assert got == "first-build", f"a session on the first package answered {got!r}"

    updated = control.update_agent_runtime(
        agentRuntimeId=runtime_id,
        agentRuntimeArtifact=_artifact(bucket, second_key),
        roleArn=role_arn,
        networkConfiguration={"networkMode": "PUBLIC"},
        protocolConfiguration={"serverProtocol": "HTTP"},
    )
    new_version = updated["agentRuntimeVersion"]
    assert new_version != first["agentRuntimeVersion"], (
        f"UpdateAgentRuntime kept version {new_version!r}"
    )
    second = _settled(ctx, control, runtime_id)
    assert second["status"] == "READY", f"update settled {second['status']!r}, expected READY"
    code_s3 = second["agentRuntimeArtifact"]["codeConfiguration"]["code"]["s3"]
    assert (code_s3["bucket"], code_s3["prefix"]) == (bucket, second_key), (
        f"the runtime now names {code_s3['prefix']!r} as its code, not the second package"
    )

    def _default_live():
        ep = control.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName="DEFAULT")
        return ep["status"] == "READY" and ep.get("liveVersion") == new_version, ep.get(
            "liveVersion"
        )

    _await(ctx, _default_live, "the DEFAULT endpoint serving the new version", 600.0)

    fresh = "sim2real-fresh-" + uuid.uuid4().hex
    got = _build_seen(data, runtime_arn, fresh)
    assert got == "second-build", f"a session started after the update answered {got!r}"
    got = _build_seen(data, runtime_arn, held)
    assert got == "first-build", (
        f"the session started before the update switched code mid-session and answered {got!r}"
    )

    stopped = data.stop_runtime_session(agentRuntimeArn=runtime_arn, runtimeSessionId=held)
    assert stopped["runtimeSessionId"] == held, "StopRuntimeSession echoed another session id"
    got = _build_seen(data, runtime_arn, held)
    assert got == "second-build", (
        f"the stopped session restarted on {got!r} instead of the package deployed now"
    )
    got = _build_seen(data, runtime_arn, fresh)
    assert got == "second-build", f"stopping one session changed another's answer to {got!r}"

    _remove_runtime(ctx, control, runtime_id)
    _reap_logs(ctx, logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
