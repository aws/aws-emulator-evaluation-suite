"""deleted-runtime-retains-runtime-log-group-and-events."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-runtime-retains-runtime-log-group-and-events"
GROUP = "environment-fidelity"
SERVICES = ['bedrock-agentcore', 'bedrock-agentcore-control', 'logs']

#: Runtime create/READY measured at ~20-30 s and delete at ~5 s; the marker reached the runtime
#: group ~7 s after the invoke returned. The deadlines are sized for the tail, not the median.
_RUNTIME_DEADLINE_S = 240


@tags("axis:happy-path", "cap:c3", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A runtime's log group exists from create, with no retention, and gets the invocation's stdout.

    After DeleteAgentRuntime the runtime is gone, but the log group and that event remain readable.
    """
    logs = ctx.client("logs")
    bac = ctx.client("bedrock-agentcore-control")
    rt = _runtime(ctx)
    found = _poll(lambda: logs.describe_log_groups(logGroupNamePrefix=rt["group"])["logGroups"],
                  lambda g: len(g) >= 1, timeout_s=60.0, description="runtime log group exists at create")
    assert [g["logGroupName"] for g in found] == [rt["group"]], f"runtime group lookup {found!r}"
    assert "retentionInDays" not in found[0], f"the service-made group should never expire: {found[0]!r}"

    marker = uuid.uuid4().hex
    session, body = _invoke(ctx, rt["arn"], marker)
    assert body == {"echo": marker}, f"invoke answered {body!r}"
    hits = _poll(lambda: _marker_hits(logs, rt["group"], marker), lambda h: len(h) >= 1,
                 timeout_s=_RUNTIME_DEADLINE_S, interval_s=5.0, description="the marker reaches the runtime group")
    assert [m for _, m in hits] == [f"SIM2REAL-MARK {marker}"], f"marker hits {hits!r}"
    assert f"[runtime-logs-{session}]" in hits[0][0], f"stream {hits[0][0]!r} does not name session {session!r}"

    assert rt["delete"]() is True, f"runtime {rt['id']!r} did not delete"
    assert rt["name"] not in _runtime_names(bac), "the deleted runtime is still listed"
    after = logs.describe_log_groups(logGroupNamePrefix=rt["group"])["logGroups"]
    assert [g["logGroupName"] for g in after] == [rt["group"]], f"after delete the group lookup is {after!r}"
    kept = _marker_hits(logs, rt["group"], marker)
    assert kept == hits, f"after delete the runtime group holds {kept!r}, before it held {hits!r}"


_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]

#: The agent the runtime runs: answers /ping, and on /invocations prints the caller's marker to
#: stdout (which AgentCore ships to the runtime log group) and echoes it back.
_MAIN_PY = """\
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        print("SIM2REAL-MARK " + str(body.get("marker")), flush=True)
        out = json.dumps({"echo": body.get("marker")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


_SUCCEEDED = "<succeeded>"


def _code_of(fn):
    """The AWS error code fn() raises, or _SUCCEEDED when it succeeds (for polling an absence)."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


def _error_code(fn):
    """The AWS error code fn() raises; an unexpected SUCCESS fails loudly instead of returning."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected the call to be rejected, it succeeded: {result!r}")


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-agentmcp-code-").lower()
    kw = {"Bucket": name}
    # S3's CreateBucket rejects a LocationConstraint naming us-east-1; this branches on that S3
    # transport rule, not on the check's target region.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}

    def _drop():
        try:
            for o in s3.list_objects_v2(Bucket=name).get("Contents", []):
                s3.delete_object(Bucket=name, Key=o["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    ctx.on_cleanup(_drop)
    s3.create_bucket(**kw)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _RES_TAGS})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _MAIN_PY)
    s3.put_object(Bucket=name, Key="agent/code.zip", Body=buf.getvalue())
    return name


def _exec_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-agentmcp-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "bedrock-agentcore.amazonaws.com"}, "Action": "sts:AssumeRole"}]}

    def _drop():
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="sim2real-agent")
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    ctx.on_cleanup(_drop)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_RES_TAGS)["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName="sim2real-agent", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                                           "logs:DescribeLogStreams", "logs:DescribeLogGroups"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
    return arn


def _runtime(ctx):
    """A READY AgentCore runtime running _MAIN_PY. Returns {"id", "arn", "name", "group", "delete"}.

    `delete()` waits for GetAgentRuntime to answer ResourceNotFound and is idempotent; the log group
    is reaped in a bounded loop because a late flush can recreate it after a delete."""
    s3, iam, logs = ctx.client("s3"), ctx.client("iam"), ctx.client("logs")
    bac = ctx.client("bedrock-agentcore-control")
    bucket = _bucket(ctx, s3)
    role_arn = _exec_role(ctx, iam, bucket)
    name = "sim2real_" + uuid.uuid4().hex[:20]
    deadline = time.monotonic() + 120
    while True:
        try:
            made = bac.create_agent_runtime(
                agentRuntimeName=name, roleArn=role_arn,
                agentRuntimeArtifact={"codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": "agent/code.zip"}},
                    "runtime": "PYTHON_3_13", "entryPoint": ["main.py"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A fresh execution role fails "Role validation failed" until IAM propagates (~10 s).
            if exc.response["Error"]["Code"] == "ValidationException" and "Role validation" in str(exc) \
                    and time.monotonic() < deadline:
                time.sleep(5)
                continue
            raise
    rid = made["agentRuntimeId"]
    group = f"/aws/bedrock-agentcore/runtimes/{rid}-DEFAULT"
    state = {"deleted": False}

    def _reap_group():
        for _ in range(4):
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            try:
                _poll(lambda: [g["logGroupName"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]],
                      lambda found: found != [], timeout_s=10.0, interval_s=5.0, description="reappearance")
            except AssertionError:
                return

    def delete():
        if not state["deleted"]:
            _poll(lambda: _code_of(lambda: bac.delete_agent_runtime(agentRuntimeId=rid)),
                  lambda c: c in (_SUCCEEDED, "ResourceNotFoundException"), timeout_s=60.0,
                  description="DeleteAgentRuntime accepted")
            _poll(lambda: _code_of(lambda: bac.get_agent_runtime(agentRuntimeId=rid)),
                  lambda c: c == "ResourceNotFoundException", timeout_s=_RUNTIME_DEADLINE_S,
                  description=f"runtime {rid} gone")
            state["deleted"] = True
        return True

    ctx.on_cleanup(_reap_group)
    ctx.on_cleanup(delete)
    status = _poll(lambda: bac.get_agent_runtime(agentRuntimeId=rid)["status"],
                   lambda s: s not in ("CREATING",), timeout_s=_RUNTIME_DEADLINE_S, description="runtime settles")
    assert status == "READY", f"runtime {rid} settled in {status!r}"
    return {"id": rid, "arn": made["agentRuntimeArn"], "name": name, "group": group, "delete": delete}


def _invoke(ctx, arn, marker):
    """InvokeAgentRuntime with a bounded retry on the cold-start refusals; returns the decoded body."""
    data = ctx.client("bedrock-agentcore")
    session = "sim2real-session-" + uuid.uuid4().hex
    deadline = time.monotonic() + 180
    while True:
        try:
            r = data.invoke_agent_runtime(agentRuntimeArn=arn, runtimeSessionId=session,
                                          payload=json.dumps({"marker": marker}).encode(),
                                          contentType="application/json", accept="application/json")
            return session, json.loads(r["response"].read())
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "ValidationException",
                                                  "RuntimeClientError", "ServiceQuotaExceededException") \
                    and time.monotonic() < deadline:
                time.sleep(2)
                continue
            raise


def _marker_hits(logs, group, marker):
    """Paginated quoted-term filter: one page can come back empty with a nextToken."""
    out = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group, filterPattern=f'"{marker}"'):
        out.extend((e["logStreamName"], e["message"]) for e in page.get("events", []))
    return out


def _runtime_names(bac):
    out = []
    for page in bac.get_paginator("list_agent_runtimes").paginate():
        out.extend(r["agentRuntimeName"] for r in page.get("agentRuntimes", []))
    return out


def _drop_source(logs, name):
    try:
        logs.delete_delivery_source(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
