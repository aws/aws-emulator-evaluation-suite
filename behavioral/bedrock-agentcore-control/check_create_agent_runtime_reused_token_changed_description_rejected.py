"""create-agent-runtime-reused-token-changed-description-rejected."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-agent-runtime-reused-token-changed-description-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_TRANSITIONAL = {"CREATING", "UPDATING", "DELETING"}

# A minimal agent: GET /ping reports healthy, POST /invocations answers a fixed body, port 8080.
_PROGRAM = '''import http.server


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, '{"status": "Healthy"}') if self.path == "/ping" else self._send(404, "{}")

    def do_POST(self):
        self._send(200, '{"ok": true}') if self.path == "/invocations" else self._send(404, "{}")


http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, settled, label: str, budget_s: float):
    """Read until ``settled(answer)``; the interval grows from 2 s to 10 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        answer = read()
        if settled(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not reached within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _runtime_name(ctx) -> str:
    """Runtime names allow letters, digits and underscores, starting with a letter."""
    return "".join(ch if ch.isalnum() else "_" for ch in ctx.unique_name("sim2real_crchg_"))[:48]


def _token() -> str:
    """An idempotency token of 40 alphanumerics, inside the 33..256 length bound."""
    return ("t" + uuid.uuid4().hex + uuid.uuid4().hex)[:40]


def _remove_bucket(s3, bucket: str) -> None:
    for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _stage_code(ctx, s3) -> tuple[str, str]:
    """Upload the agent as a zip to a bucket of the check's own; return (bucket, key)."""
    bucket = ctx.unique_name("sim2real-crchg-").lower()[:63]
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("agent.py", _PROGRAM)
    key = "bundle/agent.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=packed.getvalue())
    return bucket, key


def _runtime_role(ctx, iam, bucket: str) -> str:
    """A role the runtime service assumes, allowed to read the code and write its own logs."""
    name = ctx.unique_name("sim2real-crchg-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="code-and-logs", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="code-and-logs"),
                             "NoSuchEntity"))
    return arn


def _create(control, request: dict) -> dict:
    """CreateAgentRuntime; a role IAM has not propagated yet is refused, so that alone is retried."""
    for attempt in range(8):
        try:
            return control.create_agent_runtime(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "ValidationException"
                    and err.get("Message", "").startswith("Role validation failed")) or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateAgentRuntime returned neither an answer nor a refusal")


def _purge_logs(logs, runtime_id: str, budget_s: float) -> None:
    """Delete the runtime's log groups until three reads in a row find none."""
    prefix = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-"
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        names = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=prefix) for g in page["logGroups"]]
        clean = 0 if names else clean + 1
        for group in names:
            _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")()
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"runtime log groups kept appearing for {budget_s:.0f}s: {names!r}")
            time.sleep(2)


def _absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _retire_runtime(control, logs, runtime_id: str, budget_s: float) -> None:
    """A runtime in a transitional status refuses its delete, so wait it out, delete, wait it gone."""
    _poll(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id),
          lambda r: r["status"] not in _TRANSITIONAL, "runtime settled before delete", budget_s)
    control.delete_agent_runtime(agentRuntimeId=runtime_id)
    _poll(lambda: _absent(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id)),
          bool, "runtime gone after delete", budget_s)
    _purge_logs(logs, runtime_id, budget_s)


def _runtimes_named(control, name: str) -> list:
    return [r for page in control.get_paginator("list_agent_runtimes").paginate()
            for r in page["agentRuntimes"] if r["agentRuntimeName"] == name]


def _refused(call) -> tuple:
    """The (code, message) ``call`` is refused with; an answer instead of a refusal raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateAgentRuntime that reuses a clientToken with a different description is refused, and the
    runtime the token created keeps its description and its single version.
    """
    control = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    left = ctx.time_left()
    wait_s = 600.0 if left is None else max(60.0, min(600.0, left / 3))

    bucket, key = _stage_code(ctx, ctx.client("s3"))
    role_arn = _runtime_role(ctx, ctx.client("iam"), bucket)
    name = _runtime_name(ctx)
    token = _token()
    request = {
        "agentRuntimeName": name,
        "agentRuntimeArtifact": {"codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key}},
            "runtime": "PYTHON_3_12", "entryPoint": ["agent.py"]}},
        "roleArn": role_arn,
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "description": "original description",
        "clientToken": token,
        "tags": {"sim2real": CHECK},
    }
    first = _create(control, request)
    runtime_id = first["agentRuntimeId"]
    ctx.on_cleanup(_teardown(lambda: _retire_runtime(control, logs, runtime_id, wait_s),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", runtime_id), (
        f"the create answered runtime id {runtime_id!r} for name {name!r}"
    )
    arn_form = rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:runtime/{re.escape(runtime_id)}"
    assert re.fullmatch(arn_form, first["agentRuntimeArn"]), (
        f"the create answered runtime ARN {first['agentRuntimeArn']!r}"
    )
    assert isinstance(first["createdAt"], datetime.datetime), (
        f"the create answered createdAt {first['createdAt']!r}"
    )

    # The legal neighbour: the identical request under the same token answers the same runtime.
    same = control.create_agent_runtime(**request)
    assert (same["agentRuntimeId"], same["agentRuntimeVersion"]) == (runtime_id, "1"), (
        f"the identical resend answered {(same['agentRuntimeId'], same['agentRuntimeVersion'])!r}"
    )

    changed = dict(request, description="changed description")
    got = _refused(lambda: control.create_agent_runtime(**changed))
    assert got == ("ConflictException", "Same client token used with different request parameters for "
                                        f"resource id: {runtime_id}"), (
        f"the changed resend was refused with {got!r}"
    )

    settled = _poll(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id),
                    lambda r: r["status"] not in _TRANSITIONAL, "runtime out of CREATING", wait_s)
    assert (settled["status"], settled["agentRuntimeVersion"], settled.get("description")) == (
        "READY", "1", "original description"), (
        f"after the refused resend the runtime reads "
        f"{(settled['status'], settled['agentRuntimeVersion'], settled.get('description'))!r}"
    )
    listed = [(r["agentRuntimeId"], r.get("description")) for r in _runtimes_named(control, name)]
    assert listed == [(runtime_id, "original description")], (
        f"ListAgentRuntimes holds {listed!r} under the name after the refused resend"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
