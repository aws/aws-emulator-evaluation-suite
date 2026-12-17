"""update-agent-runtime-code-not-yet-uploaded-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-agent-runtime-code-not-yet-uploaded-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore-control", "s3"]

_REFUSAL = ("ValidationException", "S3 object not found in bucket")
_SOURCE = """\
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Agent(BaseHTTPRequestHandler):
    def _reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._reply({"status": "Healthy"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._reply({"ok": True})

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAgentRuntime naming a package not yet in S3 is refused and leaves the runtime on its
    current version and code; once the package is uploaded the identical update makes version 2.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_UpdateAgentRuntime.html
    """
    control = ctx.client("bedrock-agentcore-control")
    s3 = ctx.client("s3")
    bucket = _bucket_name(ctx)
    role_arn = _runtime_role(ctx, bucket)
    _create_bucket(ctx, s3, bucket)

    first_key, next_key = "releases/one.zip", "releases/two.zip"
    s3.put_object(Bucket=bucket, Key=first_key, Body=_package("one"))

    def artifact(key):
        return {"codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key}},
            "runtime": "PYTHON_3_12",
            "entryPoint": ["main.py"],
        }}

    made = _until_role_accepted(lambda: control.create_agent_runtime(
        agentRuntimeName=_runtime_name(ctx), agentRuntimeArtifact=artifact(first_key),
        roleArn=role_arn, networkConfiguration={"networkMode": "PUBLIC"},
        tags={"sim2real": CHECK}))
    rid = made["agentRuntimeId"]
    ctx.on_cleanup(lambda: _delete_runtime(control, rid))
    runtime = _settle(control, rid)
    assert runtime["status"] == "READY", (
        f"the first version settled at {runtime['status']!r}: {runtime.get('failureReason')!r}"
    )
    assert runtime["agentRuntimeVersion"] == "1", (
        f"a new runtime reports version {runtime['agentRuntimeVersion']!r}, expected '1'"
    )

    absent = _refusal(lambda: s3.head_object(Bucket=bucket, Key=next_key), "HeadObject")
    assert absent[0] == "404", f"the next package must not exist yet; HeadObject said {absent!r}"
    update = {"agentRuntimeId": rid, "agentRuntimeArtifact": artifact(next_key),
              "roleArn": role_arn, "networkConfiguration": {"networkMode": "PUBLIC"}}
    got = _refusal(lambda: control.update_agent_runtime(**update), "UpdateAgentRuntime")
    assert got == _REFUSAL, f"expected {_REFUSAL!r} for the missing package, got {got!r}"

    kept = control.get_agent_runtime(agentRuntimeId=rid)
    kept_key = kept["agentRuntimeArtifact"]["codeConfiguration"]["code"]["s3"]["prefix"]
    assert (kept["status"], kept["agentRuntimeVersion"], kept_key) == ("READY", "1", first_key), (
        f"after the refused update the runtime reads {kept['status']!r} version "
        f"{kept['agentRuntimeVersion']!r} code {kept_key!r}; expected READY, '1', {first_key!r}"
    )
    assert _versions(control, rid) == ["1"], (
        f"the refused update left versions {_versions(control, rid)!r}, expected only ['1']"
    )

    s3.put_object(Bucket=bucket, Key=next_key, Body=_package("two"))
    _until_role_accepted(lambda: control.update_agent_runtime(**update))
    runtime = _settle(control, rid)
    now_key = runtime["agentRuntimeArtifact"]["codeConfiguration"]["code"]["s3"]["prefix"]
    assert (runtime["status"], runtime["agentRuntimeVersion"], now_key) == (
        "READY", "2", next_key), (
        f"the identical update settled at {runtime['status']!r} version "
        f"{runtime['agentRuntimeVersion']!r} code {now_key!r}; expected READY, '2', {next_key!r}"
    )
    assert _versions(control, rid) == ["1", "2"], (
        f"ListAgentRuntimeVersions reports {_versions(control, rid)!r}, expected ['1', '2']"
    )


def _versions(control, rid):
    found, token = [], None
    while True:
        kwargs = {"agentRuntimeId": rid}
        if token:
            kwargs["nextToken"] = token
        page = control.list_agent_runtime_versions(**kwargs)
        found.extend(v["agentRuntimeVersion"] for v in page["agentRuntimes"])
        token = page.get("nextToken")
        if not token:
            return sorted(found, key=int)


def _refusal(call, what):
    """The (code, message) of a refused call; raises when the call succeeds."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"{what} succeeded; expected a refusal")


def _until_role_accepted(call):
    """Retry only while the new execution role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "Role validation failed" not in err.get(
                "Message", ""
            ) or attempt == 9:
                raise
        time.sleep(min(2 * 2 ** attempt, 20))
    raise AssertionError("role never became assumable")


def _settle(control, rid):
    deadline = time.monotonic() + 300
    while True:
        runtime = control.get_agent_runtime(agentRuntimeId=rid)
        if runtime["status"] not in ("CREATING", "UPDATING"):
            return runtime
        if time.monotonic() > deadline:
            raise AssertionError(f"runtime still {runtime['status']!r} after 300s")
        time.sleep(2)


def _delete_runtime(control, rid):
    """Delete the runtime and read until the service reports it gone."""
    deadline = time.monotonic() + 240
    while True:
        try:
            control.delete_agent_runtime(agentRuntimeId=rid)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    while True:
        try:
            control.get_agent_runtime(agentRuntimeId=rid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("runtime still readable after its delete")
        time.sleep(2)


def _package(release):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
        zf.writestr("RELEASE", release)
    return buf.getvalue()


def _runtime_name(ctx):
    raw = "".join(c for c in ctx.unique_name("sim2realupdpkg") if c.isalnum())
    return raw[:48]


def _bucket_name(ctx):
    raw = ctx.unique_name("sim2real-xsvc-updpkg-").lower()
    return "".join(c if c.isalnum() or c == "-" else "-" for c in raw)[:63].strip("-")


def _create_bucket(ctx, s3, bucket):
    # us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _drop_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _runtime_role(ctx, bucket):
    """An execution role that may read the code bucket and write its own logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-updpkg-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                    "logs:DescribeLogGroups", "logs:DescribeLogStreams",
                    "xray:PutTraceSegments", "xray:PutTelemetryRecords",
                    "cloudwatch:PutMetricData"],
         "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="runtime-access",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime-access"),
        "NoSuchEntity"))
    return role["Arn"]


def _gone_ok(undo, code):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
