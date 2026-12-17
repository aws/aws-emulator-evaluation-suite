"""delete-agent-runtime-endpoint-replayed-client-token-deletes-once."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-agent-runtime-endpoint-replayed-client-token-deletes-once"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_BUSY = ("CREATING", "UPDATING")
_RUNTIME_WAIT_S = 600.0

# The HTTP protocol contract: serve GET /ping and POST /invocations on 0.0.0.0:8080.
_AGENT_SOURCE = """import json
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
        if self.path == "/ping":
            self._reply({"status": "Healthy"})
        else:
            self.send_error(404)

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        payload = self.rfile.read(size).decode() if size else ""
        if self.path == "/invocations":
            self._reply({"echo": payload})
        else:
            self.send_error(404)


ThreadingHTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done`` holds for the answer; raise quoting the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _gone(read, what: str, budget_s: float) -> None:
    """Read until the resource answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _ident(ctx, prefix: str) -> str:
    """A runtime or endpoint name: a letter first, then letters, digits and underscores."""
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name(prefix))[:48]


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket)
    for obj in listed.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _code_artifact(ctx) -> dict:
    """A one-file Python package in the check's own bucket, as a codeConfiguration artifact."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-epidem-code-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _AGENT_SOURCE)
    key = "package/app.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=blob.getvalue())
    return {"codeConfiguration": {"code": {"s3": {"bucket": bucket, "prefix": key}},
                                  "runtime": "PYTHON_3_12", "entryPoint": ["app.py"]},
            "_bucket": bucket}


def _execution_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-epidem-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="runtime-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime-access"),
                             "NoSuchEntity"))
    return arn


def _create_runtime(control, args: dict) -> dict:
    """CreateAgentRuntime, retried only on the role-validation refusal a just-created role gets."""
    for attempt in range(8):
        try:
            return control.create_agent_runtime(**args)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and err.get("Message", "").startswith(
                "Role validation failed")
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateAgentRuntime was neither accepted nor refused")


def _reap_runtime_logs(logs, runtime_id: str, budget_s: float, clean_reads: int = 3) -> None:
    """Delete the log groups the runtime's endpoints were given until several reads find none."""
    prefix = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-"
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < clean_reads:
        found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=prefix) for g in page["logGroups"]]
        if found:
            absent = 0
            for name in found:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            absent += 1
        if absent < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"runtime log groups still present after {budget_s:.0f}s: {found!r}")
            time.sleep(2)


def _drop_runtime(control, logs, runtime_id: str, budget_s: float) -> None:
    """Wait the runtime out of CREATING or UPDATING, which refuse a delete, then delete it."""
    _wait_for(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id),
              lambda r: r["status"] not in _BUSY, "runtime out of a transitional status", budget_s)
    control.delete_agent_runtime(agentRuntimeId=runtime_id)
    _gone(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id), "agent runtime", budget_s)
    _reap_runtime_logs(logs, runtime_id, budget_s)


def _drop_endpoint(control, runtime_id: str, name: str, budget_s: float) -> None:
    _wait_for(lambda: control.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=name),
              lambda e: e["status"] not in _BUSY, "endpoint out of a transitional status", budget_s)
    control.delete_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=name)
    _gone(lambda: control.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=name),
          f"endpoint {name}", budget_s)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteAgentRuntimeEndpoint resent at once with its token returns the first answer, or the token
    refusal if the delete already finished; once the endpoint is gone the token is refused, and
    DEFAULT and the runtime stay READY.
    """
    control = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    budget_s = min(_RUNTIME_WAIT_S, ctx.time_left() / 2)

    artifact = _code_artifact(ctx)
    role_arn = _execution_role(ctx, artifact.pop("_bucket"))
    runtime_id = _create_runtime(control, {
        "agentRuntimeName": _ident(ctx, "sim2real_epidem_"),
        "agentRuntimeArtifact": artifact,
        "roleArn": role_arn,
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "tags": {"sim2real": CHECK},
    })["agentRuntimeId"]
    ctx.on_cleanup(_teardown(lambda: _drop_runtime(control, logs, runtime_id, budget_s),
                             "ResourceNotFoundException"))
    runtime = _wait_for(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id),
                        lambda r: r["status"] not in _BUSY, "runtime settled", budget_s)
    assert runtime["status"] == "READY", f"the runtime settled as {runtime['status']!r}"

    endpoint = _ident(ctx, "sim2real_ep_")
    control.create_agent_runtime_endpoint(agentRuntimeId=runtime_id, name=endpoint, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _drop_endpoint(control, runtime_id, endpoint, budget_s),
                             "ResourceNotFoundException"))
    ready = _wait_for(lambda: control.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=endpoint),
                      lambda e: e["status"] not in _BUSY, "endpoint settled", budget_s)
    assert ready["status"] == "READY", f"the endpoint settled as {ready['status']!r}"

    token = uuid.uuid4().hex + uuid.uuid4().hex[:8]
    first = control.delete_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=endpoint, clientToken=token)
    token_refused = ("ConflictException", f"Previous operation with clientToken {token} failed or resource "
                                          "was deleted. Please retry without clientToken.")
    shape = ("status", "agentRuntimeId", "endpointName")
    try:
        resent = control.delete_agent_runtime_endpoint(
            agentRuntimeId=runtime_id, endpointName=endpoint, clientToken=token)
    except ClientError as exc:
        answer = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        assert answer == token_refused, f"the immediate resend was refused with {answer!r}"
    else:
        assert [resent.get(k) for k in shape] == [first.get(k) for k in shape], (
            f"the resend answered {[resent.get(k) for k in shape]!r}, the first delete {[first.get(k) for k in shape]!r}"
        )
    assert (first.get("agentRuntimeId"), first.get("endpointName")) == (runtime_id, endpoint), (
        f"the delete answered for {(first.get('agentRuntimeId'), first.get('endpointName'))!r}"
    )

    _gone(lambda: control.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=endpoint),
          f"endpoint {endpoint}", budget_s)
    late = _refusal(lambda: control.delete_agent_runtime_endpoint(
        agentRuntimeId=runtime_id, endpointName=endpoint, clientToken=token))
    assert late == token_refused, (
        f"a resend of the token once the endpoint was gone answered {late!r}"
    )
    fresh = _refusal(lambda: control.delete_agent_runtime_endpoint(
        agentRuntimeId=runtime_id, endpointName=endpoint, clientToken=uuid.uuid4().hex + "fresh0token"))
    assert fresh == ("ResourceNotFoundException",
                     f"Agent '{runtime_id}' or endpoint '{endpoint}' was not found. "
                     "Please check the agent ID and endpoint name and try again."), (
        f"a delete under a new token after the endpoint was gone answered {fresh!r}"
    )

    survivors = {e["name"]: e["status"] for e in control.list_agent_runtime_endpoints(
        agentRuntimeId=runtime_id)["runtimeEndpoints"]}
    assert survivors == {"DEFAULT": "READY"}, f"the runtime lists endpoints {survivors!r}"
    assert control.get_agent_runtime(agentRuntimeId=runtime_id)["status"] == "READY", (
        "the runtime left READY after its endpoint's delete was resent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
