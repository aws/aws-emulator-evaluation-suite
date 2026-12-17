"""invoke-qualifier-naming-no-endpoint-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-qualifier-naming-no-endpoint-rejected"
GROUP = "runtime-endpoint-qualifier"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "logs"]

_CODE_KEY = "bundle/agent.zip"
_TAGS = {"sim2real": CHECK}
_SETTLE_S = 300.0
_TEARDOWN_S = 30.0

#: A stdlib HTTP agent: /ping answers 200; /invocations prints a tagged line naming the caller's
#: token to stdout and answers with the token, so the line can be found in exactly one group.
_AGENT_SOURCE = """\
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Agent(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        request = json.loads(self.rfile.read(size) or b"{}")
        token = str(request.get("token"))
        print("endpoint-log-probe " + token, flush=True)
        reply = json.dumps({"seen": token}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *_):
        return


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _until(read, done, *, budget_s, what, pause_s=2.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause_s)
        value = read()
    return value


def _presence(fn):
    """``"present"`` when ``fn`` returns, else the error code it raises; for polling a delete."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present"


def _forget(undo, *gone):
    """A teardown that accepts only the resource's own not-found codes and raises on anything else."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _reap_group(logs, name, budget_s=120.0):
    """Delete a log group until two reads in a row find it absent; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 2:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            clean = 0
            _forget(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 2:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept returning for {budget_s}s")
            time.sleep(1)


def _code_bucket(ctx, s3):
    """A private bucket holding the agent zip; its teardown empties and deletes it."""
    bucket = ctx.unique_name("sim2real-epl-code-").lower()
    args = {"Bucket": bucket}
    # CreateBucket refuses a LocationConstraint naming us-east-1, so it is passed only elsewhere.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}

    def drop():
        try:
            listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
            for obj in listed:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    s3.create_bucket(**args)
    ctx.on_cleanup(drop)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", _AGENT_SOURCE)
    s3.put_object(Bucket=bucket, Key=_CODE_KEY, Body=blob.getvalue())
    return bucket


def _agent_role(ctx, iam, bucket):
    """An execution role AgentCore may assume: write its own logs and read the code object."""
    name = ctx.unique_name("sim2real-epl-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                    "logs:DescribeLogGroups", "logs:DescribeLogStreams"]},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_forget(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="agent-runtime", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_forget(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent-runtime"),
                           "NoSuchEntity"))
    return arn


def _runtime(ctx, control, logs, role_arn, bucket):
    """A READY runtime running the agent zip; its teardown waits until GetAgentRuntime is not-found."""
    name = "sim2real_epl_" + uuid.uuid4().hex[:16]
    for attempt in range(10):
        try:
            made = control.create_agent_runtime(
                agentRuntimeName=name, roleArn=role_arn,
                agentRuntimeArtifact={"codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": _CODE_KEY}},
                    "runtime": "PYTHON_3_13", "entryPoint": ["main.py"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"}, tags=_TAGS)
            break
        except ClientError as exc:
            # A new execution role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(2 ** min(attempt, 3))
    runtime_id = made["agentRuntimeId"]
    ctx.on_cleanup(lambda: _reap_group(logs, f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"))

    def delete(budget_s=_TEARDOWN_S):
        # A runtime that is already gone answers DeleteAgentRuntime with AccessDenied, so read first.
        if _presence(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id)) \
                == "ResourceNotFoundException":
            return
        _forget(lambda: control.delete_agent_runtime(agentRuntimeId=runtime_id),
                "ResourceNotFoundException")()
        _until(lambda: _presence(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id)),
               lambda c: c == "ResourceNotFoundException", budget_s=budget_s, what="runtime deleted")

    ctx.on_cleanup(delete)
    status = _until(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id)["status"],
                    lambda s: s != "CREATING", budget_s=_SETTLE_S, what="runtime create settles")
    assert status == "READY", f"runtime settled at {status!r}, expected 'READY'"
    return runtime_id, made["agentRuntimeArn"], delete


def _endpoint(ctx, control, logs, runtime_id, name):
    """A READY named endpoint on the runtime; its teardown waits until the endpoint is not-found."""
    group = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-{name}"
    ctx.on_cleanup(lambda: _reap_group(logs, group))
    control.create_agent_runtime_endpoint(agentRuntimeId=runtime_id, name=name, tags=_TAGS)

    def delete(budget_s=_TEARDOWN_S):
        if _presence(lambda: control.get_agent_runtime_endpoint(agentRuntimeId=runtime_id,
                                                                endpointName=name)) \
                == "ResourceNotFoundException":
            return
        _forget(lambda: control.delete_agent_runtime_endpoint(agentRuntimeId=runtime_id,
                                                              endpointName=name),
                "ResourceNotFoundException")()
        _until(lambda: _presence(lambda: control.get_agent_runtime_endpoint(agentRuntimeId=runtime_id,
                                                                        endpointName=name)),
               lambda c: c == "ResourceNotFoundException", budget_s=budget_s,
               what=f"endpoint {name} deleted")

    ctx.on_cleanup(delete)
    status = _until(lambda: control.get_agent_runtime_endpoint(agentRuntimeId=runtime_id,
                                                               endpointName=name)["status"],
                    lambda s: s not in ("CREATING", "UPDATING"), budget_s=_SETTLE_S,
                    what=f"endpoint {name} settles")
    assert status == "READY", f"endpoint {name} settled at {status!r}, expected 'READY'"
    return group, delete


def _invoke(data, arn, token, qualifier=None):
    """Invoke the agent with ``token``, retrying the cold-start refusals a few times; the decoded reply."""
    args = {"agentRuntimeArn": arn, "runtimeSessionId": "sim2real-epl-" + uuid.uuid4().hex,
            "payload": json.dumps({"token": token}).encode(), "contentType": "application/json",
            "accept": "application/json"}
    if qualifier is not None:
        args["qualifier"] = qualifier
    for attempt in range(10):
        try:
            return json.loads(data.invoke_agent_runtime(**args)["response"].read())
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("RuntimeClientError", "ResourceNotFoundException") \
                    or attempt == 9:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _lines(logs, group, token):
    """Every event in ``group`` that carries ``token``; an absent group holds none."""
    found = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern=f'"{token}"'):
            found.extend(e["message"].strip() for e in page.get("events", []))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An invocation whose qualifier names no endpoint of the runtime is refused, runs no agent code
    and makes no log group for that name; once the endpoint exists the identical call is served.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agent-runtime-versioning.html
    """
    s3, iam, logs = ctx.client("s3"), ctx.client("iam"), ctx.client("logs")
    control, data = ctx.client("bedrock-agentcore-control"), ctx.client("bedrock-agentcore")
    bucket = _code_bucket(ctx, s3)
    role_arn = _agent_role(ctx, iam, bucket)
    runtime_id, runtime_arn, retire_runtime = _runtime(ctx, control, logs, role_arn, bucket)
    default_group = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-DEFAULT"

    control_token = "ok" + uuid.uuid4().hex
    reply = _invoke(data, runtime_arn, control_token, qualifier="DEFAULT")
    assert reply == {"seen": control_token}, f"the DEFAULT invocation answered {reply!r}"
    got = _until(lambda: _lines(logs, default_group, control_token), bool, budget_s=_SETTLE_S,
                 what="the control line in the DEFAULT group")
    assert got == [f"endpoint-log-probe {control_token}"], f"DEFAULT group lines {got!r}"

    missing = "sim2real_ep_" + uuid.uuid4().hex[:12]
    missing_group = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-{missing}"
    ctx.on_cleanup(lambda: _reap_group(logs, missing_group))
    refused_token = "no" + uuid.uuid4().hex
    session = "sim2real-epl-" + uuid.uuid4().hex
    request = {"agentRuntimeArn": runtime_arn, "runtimeSessionId": session, "qualifier": missing,
               "payload": json.dumps({"token": refused_token}).encode(),
               "contentType": "application/json", "accept": "application/json"}
    try:
        served = data.invoke_agent_runtime(**request)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"the unknown qualifier was served: {served['response'].read()!r}")
    assert code == "ResourceNotFoundException", f"the unknown qualifier was refused with {code!r}"
    # The message names the runtime by ARN; only its account-free head and tail are compared.
    head = f"No endpoint or agent found with qualifier '{missing}' for agent '"
    tail = f":runtime/{runtime_id}'"
    assert message.startswith(head) and message.endswith(tail), (
        f"the refusal message {message!r} does not name the unknown qualifier and the runtime")

    # A later DEFAULT line bounds the absence: once it has landed, a line of the refused call would have too.
    marker = "mk" + uuid.uuid4().hex
    reply = _invoke(data, runtime_arn, marker, qualifier="DEFAULT")
    assert reply == {"seen": marker}, f"the marker invocation answered {reply!r}"
    got = _until(lambda: _lines(logs, default_group, marker), bool, budget_s=_SETTLE_S,
                 what="the marker line in the DEFAULT group")
    assert got == [f"endpoint-log-probe {marker}"], f"DEFAULT group marker lines {got!r}"
    stray = _lines(logs, default_group, refused_token)
    assert stray == [], f"the refused call ran the agent: DEFAULT group holds {stray!r}"
    groups = [g["logGroupName"] for g in
              logs.describe_log_groups(logGroupNamePrefix=missing_group)["logGroups"]]
    assert groups == [], f"the refused qualifier left log groups {groups!r}"

    _, retire_endpoint = _endpoint(ctx, control, logs, runtime_id, missing)
    reply = _invoke(data, runtime_arn, refused_token, qualifier=missing)
    assert reply == {"seen": refused_token}, f"once the endpoint exists the call answered {reply!r}"
    got = _until(lambda: _lines(logs, missing_group, refused_token), bool, budget_s=_SETTLE_S,
                 what="the restored call's line in the new endpoint group")
    assert got == [f"endpoint-log-probe {refused_token}"], f"new endpoint group lines {got!r}"
    retire_endpoint(_SETTLE_S)
    retire_runtime(_SETTLE_S)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
