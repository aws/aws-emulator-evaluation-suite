"""create-agent-runtime-endpoint-repeated-client-token-yields-one-endpoint."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-agent-runtime-endpoint-repeated-client-token-yields-one-endpoint"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_ENTRY = "app.py"
# A standard-library HTTP agent on the runtime's default port: /ping for health, POST /invocations.
_SOURCE = """\
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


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
        size = int(self.headers.get("Content-Length") or 0)
        self._reply({"echo": self.rfile.read(size).decode()})


ThreadingHTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _gone_or(fn, code: str) -> None:
    """Run a delete; only the resource's own not-found ``code`` means it was already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _code_bucket(ctx) -> tuple[str, str]:
    """A private bucket holding a one-file Python package; returns (bucket, key)."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-epidem-")
    # A LocationConstraint is accepted only outside us-east-1.
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(lambda: _gone_or(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(_ENTRY, _SOURCE)
    key = "pkg/agent.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=blob.getvalue())
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=key))
    return bucket, key


def _runtime_role(ctx, bucket: str) -> str:
    """An execution role that may read the package and write the runtime's own logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-epidem-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    perms = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="runtime", PolicyDocument=json.dumps(perms))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime"))
    return arn


def _wait_status(read, label: str, budget_s: float = 300.0) -> dict:
    """Read until the status leaves CREATING/UPDATING; returns the last read."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = read()
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {got['status']!r} after {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _wait_gone(read, label: str, budget_s: float = 300.0) -> None:
    """Read until ResourceNotFoundException; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still present ({status!r}) after {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_runtime(bac, runtime_id: str) -> None:
    """Delete the runtime once it is settled, then wait until it no longer reads."""
    try:
        _wait_status(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id), "runtime")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    bac.delete_agent_runtime(agentRuntimeId=runtime_id)
    _wait_gone(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id), "runtime")


def _drop_endpoint(bac, runtime_id: str, endpoint: str) -> None:
    """Delete the named endpoint once it is settled, then wait until it no longer reads."""
    read = lambda: bac.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=endpoint)  # noqa: E731
    try:
        _wait_status(read, "endpoint")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    bac.delete_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=endpoint)
    _wait_gone(read, "endpoint")


def _reap_runtime_logs(logs, runtime_id: str) -> None:
    """Delete the log groups the runtime's endpoints write under its own id."""
    prefix = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-"
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix):
        for group in page["logGroups"]:
            _gone_or(lambda g=group["logGroupName"]: logs.delete_log_group(logGroupName=g),
                     "ResourceNotFoundException")


def _create_runtime(bac, kwargs: dict) -> dict:
    """CreateAgentRuntime, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return bac.create_agent_runtime(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] in ("AccessDeniedException", "ValidationException") and (
                "role" in err.get("Message", "").lower()
            )
            if not retryable or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateAgentRuntime retries exhausted")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAgentRuntimeEndpoint repeated with one clientToken and identical parameters returns the
    first call's endpoint, before and after it is READY, and the runtime lists that endpoint once.
    """
    bac = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    bucket, key = _code_bucket(ctx)
    role_arn = _runtime_role(ctx, bucket)

    runtime = _create_runtime(bac, {
        "agentRuntimeName": ctx.unique_name("sim2real_epidem_").replace("-", "_"),
        "agentRuntimeArtifact": {"codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key}},
            "runtime": "PYTHON_3_12",
            "entryPoint": [_ENTRY],
        }},
        "roleArn": role_arn,
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "tags": {"sim2real": CHECK},
    })
    runtime_id = runtime["agentRuntimeId"]
    ctx.on_cleanup(lambda: _reap_runtime_logs(logs, runtime_id))
    ctx.on_cleanup(lambda: _drop_runtime(bac, runtime_id))
    assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,99}-[a-zA-Z0-9]{10}", runtime_id), (
        f"agentRuntimeId has an unexpected shape ({len(runtime_id)} characters)"
    )
    runtime_arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/{runtime_id}"
    assert runtime["agentRuntimeArn"] == runtime_arn, (
        "agentRuntimeArn is not runtime/<agentRuntimeId> in this account and Region"
    )
    settled = _wait_status(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id), "runtime")
    assert settled["status"] == "READY", f"runtime ended {settled['status']!r}: {settled.get('failureReason')!r}"

    endpoint = ctx.unique_name("sim2real_ep_").replace("-", "_")
    request = {
        "agentRuntimeId": runtime_id,
        "name": endpoint,
        "description": "endpoint created under one client token",
        "clientToken": uuid.uuid4().hex + uuid.uuid4().hex[:8],
        "tags": {"sim2real": CHECK},
    }
    first = bac.create_agent_runtime_endpoint(**request)
    ctx.on_cleanup(lambda: _drop_endpoint(bac, runtime_id, endpoint))
    assert first["agentRuntimeEndpointArn"] == f"{runtime_arn}/runtime-endpoint/{endpoint}", (
        "agentRuntimeEndpointArn is not <agentRuntimeArn>/runtime-endpoint/<name>"
    )
    assert first["agentRuntimeArn"] == runtime_arn, "the endpoint names a different runtime ARN"
    assert re.fullmatch(r"[1-9][0-9]{0,4}", first["targetVersion"]), (
        f"targetVersion {first['targetVersion']!r} is not a runtime version number"
    )
    second = bac.create_agent_runtime_endpoint(**request)
    for field in ("agentRuntimeEndpointArn", "agentRuntimeArn", "targetVersion"):
        assert second[field] == first[field], (
            f"the repeated call's {field} differs from the first call's ({second[field]!r} vs {first[field]!r})"
        )

    ready = _wait_status(
        lambda: bac.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=endpoint),
        "endpoint",
    )
    assert ready["status"] == "READY", f"endpoint ended {ready['status']!r}"
    assert ready["agentRuntimeEndpointArn"] == first["agentRuntimeEndpointArn"], (
        "GetAgentRuntimeEndpoint names a different endpoint than the create calls returned"
    )

    third = bac.create_agent_runtime_endpoint(**request)
    assert third["agentRuntimeEndpointArn"] == first["agentRuntimeEndpointArn"], (
        "a replay after the endpoint became READY returned a different endpoint"
    )
    after = bac.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=endpoint)
    assert (after["status"], after["liveVersion"]) == ("READY", ready["liveVersion"]), (
        f"the replay changed the endpoint to {(after['status'], after['liveVersion'])!r}"
    )

    names = []
    for page in bac.get_paginator("list_agent_runtime_endpoints").paginate(agentRuntimeId=runtime_id):
        names.extend(e["name"] for e in page["runtimeEndpoints"])
    assert names.count(endpoint) == 1, (
        f"the runtime lists the endpoint {names.count(endpoint)} time(s); its endpoints are {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
