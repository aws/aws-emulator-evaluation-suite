"""create-agent-runtime-code-in-absent-bucket-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-agent-runtime-code-in-absent-bucket-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAgentRuntime naming a code bucket that does not exist is refused and creates nothing;
    once that bucket and its package exist, the identical request yields a READY runtime.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-get-started-code-deploy.html
    """
    control = ctx.client("bedrock-agentcore-control")
    s3 = ctx.client("s3")
    bucket = _bucket_name(ctx)
    role_arn = _runtime_role(ctx, bucket)

    missing = _refusal(lambda: s3.head_bucket(Bucket=bucket), f"HeadBucket({bucket})")
    assert missing[0] == "404", f"the code bucket must not exist yet; HeadBucket said {missing!r}"

    key = "packages/agent.zip"
    name = _runtime_name(ctx)
    request = {
        "agentRuntimeName": name,
        "agentRuntimeArtifact": {"codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key}},
            "runtime": "PYTHON_3_12",
            "entryPoint": ["main.py"],
        }},
        "roleArn": role_arn,
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "tags": {"sim2real": CHECK},
    }

    try:
        made = _until_role_accepted(lambda: control.create_agent_runtime(**request))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        rid = made["agentRuntimeId"]
        ctx.on_cleanup(lambda: _delete_runtime(control, rid))
        raise AssertionError(f"CreateAgentRuntime accepted code in the absent bucket {bucket!r}")
    assert got == _REFUSAL, f"expected {_REFUSAL!r} for the absent bucket, got {got!r}"
    assert name not in _runtime_names(control), (
        f"runtime {name!r} is listed although its create was refused"
    )

    _create_bucket(ctx, s3, bucket)
    package = _package()
    s3.put_object(Bucket=bucket, Key=key, Body=package)
    stored = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert stored == package, f"S3 returned {len(stored)} bytes, wrote {len(package)}"

    made = _until_role_accepted(lambda: control.create_agent_runtime(**request))
    rid = made["agentRuntimeId"]
    ctx.on_cleanup(lambda: _delete_runtime(control, rid))
    runtime = _settle(control, rid)
    assert runtime["status"] == "READY", (
        f"the identical create settled at {runtime['status']!r}: {runtime.get('failureReason')!r}"
    )
    location = runtime["agentRuntimeArtifact"]["codeConfiguration"]["code"]["s3"]
    assert (location["bucket"], location["prefix"]) == (bucket, key), (
        f"GetAgentRuntime reports code at {location!r}, expected the package just uploaded"
    )
    assert name in _runtime_names(control), f"READY runtime {name!r} is missing from the list"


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


def _runtime_names(control):
    names, token = set(), None
    while True:
        page = control.list_agent_runtimes(**({"nextToken": token} if token else {}))
        names.update(r["agentRuntimeName"] for r in page["agentRuntimes"])
        token = page.get("nextToken")
        if not token:
            return names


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


def _package():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _runtime_name(ctx):
    raw = "".join(c for c in ctx.unique_name("sim2realabsbkt") if c.isalnum())
    return raw[:48]


def _bucket_name(ctx):
    raw = ctx.unique_name("sim2real-xsvc-absbkt-").lower()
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
    name = ctx.unique_name("sim2real-xsvc-absbkt-")[:64]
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
