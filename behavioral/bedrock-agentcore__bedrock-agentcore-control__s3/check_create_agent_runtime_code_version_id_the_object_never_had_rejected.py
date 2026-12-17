"""create-agent-runtime-code-version-id-the-object-never-had-rejected."""

from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-agent-runtime-code-version-id-the-object-never-had-rejected"
GROUP = "code-version-pinning"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "s3"]

# The agent answers every POST with the build label baked into its own source, so the answer names
# the object version the runtime was deployed from.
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
    name = ctx.unique_name("sim2real-xsvc-codever-").lower()[:63]
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop():
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=name, Key=item["Key"], VersionId=item["VersionId"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _runtime_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-xsvc-codever-")[:64]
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


def _artifact(bucket, key, version_id):
    return {
        "codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key, "versionId": version_id}},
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


def _refusal(fn):
    """The ClientError ``fn`` raises, as (code, message); a call that succeeds is a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _runtime_names(control):
    names = set()
    token = None
    while True:
        page = control.list_agent_runtimes(**({"nextToken": token} if token else {}))
        names.update(r["agentRuntimeName"] for r in page.get("agentRuntimes", []))
        token = page.get("nextToken")
        if not token:
            return names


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
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """CreateAgentRuntime refuses an S3 code versionId the object never had and creates nothing; the
    object's real first versionId is accepted and served even though a newer version is current.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_S3Location.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    bucket = _code_bucket(ctx, s3)
    key = "agents/agent.zip"
    first_version = s3.put_object(Bucket=bucket, Key=key, Body=_package("first-build"))["VersionId"]
    latest_version = s3.put_object(Bucket=bucket, Key=key, Body=_package("later-build"))["VersionId"]
    assert first_version != latest_version, "a versioned bucket reused one VersionId for two writes"
    role_arn = _runtime_role(ctx, iam, bucket)

    def _create(name, version_id):
        return control.create_agent_runtime(
            agentRuntimeName=name,
            agentRuntimeArtifact=_artifact(bucket, key, version_id),
            roleArn=role_arn,
            networkConfiguration={"networkMode": "PUBLIC"},
            protocolConfiguration={"serverProtocol": "HTTP"},
            tags={"sim2real": CHECK},
        )

    # Positive control first: it also waits out IAM propagation of the new role.
    name = "sim2real_codever_" + uuid.uuid4().hex[:20]
    created = None
    pause = 2.0
    for attempt in range(10):
        try:
            created = _create(name, first_version)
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
    ready = _settled(ctx, control, runtime_id)
    assert ready["status"] == "READY", f"runtime settled {ready['status']!r}, expected READY"
    code_s3 = ready["agentRuntimeArtifact"]["codeConfiguration"]["code"]["s3"]
    assert code_s3.get("versionId") == first_version, "the runtime does not report the pinned versionId"
    got = _build_seen(data, runtime_arn, "sim2real-codever-" + uuid.uuid4().hex)
    assert got == "first-build", (
        f"a runtime pinned to the first object version answered {got!r}, not that version's code"
    )

    rejected_name = "sim2real_codever_bad_" + uuid.uuid4().hex[:16]
    never_version = "nEvErAvErSiOn" + uuid.uuid4().hex[:19]
    code, msg = _refusal(lambda: _create(rejected_name, never_version))
    # The S3 request ids in the message differ on every call; everything else is compared exactly.
    msg = re.sub(r"Extended Request ID: [^)]+\)", "Extended Request ID: <id>)", msg)
    msg = re.sub(r"Request ID: [A-Z0-9]+,", "Request ID: <id>,", msg)
    expected = (
        "S3 operation failed: Bad Request (Service: S3, Status Code: 400, "
        "Request ID: <id>, Extended Request ID: <id>)"
    )
    assert (code, msg) == ("ValidationException", expected), (
        f"CreateAgentRuntime with a versionId the object never had answered {code!r}: {msg!r}"
    )
    assert rejected_name not in _runtime_names(control), (
        "the refused CreateAgentRuntime still left a runtime under its name"
    )

    _remove_runtime(ctx, control, runtime_id)
    _reap_logs(ctx, logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
