"""agent-runtime-jwt-authorizer-deleted-user-pool-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-runtime-jwt-authorizer-deleted-user-pool-rejected"
GROUP = "runtime-authorizer"
SERVICES = ["bedrock-agentcore-control", "cognito-idp"]

_POLICY = "runtime-code-read"
_KEY = "agent/package.zip"
# The refusal quotes the identity service's answer to the discovery fetch, with its request id.
_FETCH_FAILED = ("Failed to fetch discovery document (Service: AgentCredentialProvider, "
                 "Status Code: 400, ")
_REQUEST_ID = "Request ID: "
# The attempt count is the caller's retry choice, so only its shape is graded.
_ATTEMPTS = re.compile(r" \(SDK Attempt Count: \d+\)")
# The runtime keeps a server on 0.0.0.0:8080 answering GET /ping and POST /invocations.
_AGENT = """import json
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


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, budget_s, what):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` with the last status."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last status "
                                 f"{value.get('status')!r}")
        time.sleep(2)


def _attempt(fn):
    """``("ok", response)`` or ``(code, message)`` of the refused call."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _discovery(ctx, pool_id):
    return (f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
            "/.well-known/openid-configuration")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAgentRuntime with a custom JWT authorizer whose discovery URL names a deleted user pool
    is refused; the same request naming a live pool and its app client becomes READY.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-oauth.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    control = ctx.client("bedrock-agentcore-control")

    live_pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-rtjwt"),
                                     UserPoolTags={"sim2real": CHECK})["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=live_pool),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=live_pool, ClientName="sim2real-runtime-caller",
        GenerateSecret=False)["UserPoolClient"]["ClientId"]
    dead_pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-rtdead"),
                                     UserPoolTags={"sim2real": CHECK})["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=dead_pool),
                             "ResourceNotFoundException"))
    dead_client = idp.create_user_pool_client(
        UserPoolId=dead_pool, ClientName="sim2real-runtime-caller",
        GenerateSecret=False)["UserPoolClient"]["ClientId"]
    idp.delete_user_pool(UserPoolId=dead_pool)
    gone = _attempt(lambda: idp.describe_user_pool(UserPoolId=dead_pool))
    assert gone[0] == "ResourceNotFoundException", f"the deleted user pool still reads: {gone[0]!r}"

    bucket = ctx.unique_name("sim2real-xsvc-rtjwt").lower()[:63]
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _AGENT)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=package.getvalue())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchKey"))

    role = ctx.unique_name("sim2real-xsvc-rtjwt")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    read_code = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject"],
        "Resource": f"arn:{partition}:s3:::{bucket}/{_KEY}"}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(read_code))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))

    base = "".join(c for c in ctx.unique_name("") if c.isalnum())
    live_name = ("sim2realRtLive" + base)[:48]
    dead_name = ("sim2realRtDead" + base)[:48]

    def create(name, pool_id, app_client):
        return control.create_agent_runtime(
            agentRuntimeName=name,
            agentRuntimeArtifact={"codeConfiguration": {
                "code": {"s3": {"bucket": bucket, "prefix": _KEY}},
                "runtime": "PYTHON_3_12", "entryPoint": ["main.py"]}},
            roleArn=role_arn,
            networkConfiguration={"networkMode": "PUBLIC"},
            authorizerConfiguration={"customJWTAuthorizer": {
                "discoveryUrl": _discovery(ctx, pool_id), "allowedClients": [app_client]}},
            tags={"sim2real": CHECK})

    def delete_runtime(runtime_id):
        _teardown(lambda: control.delete_agent_runtime(agentRuntimeId=runtime_id),
                  "ResourceNotFoundException")()
        deadline = time.monotonic() + 240
        while True:
            try:
                control.get_agent_runtime(agentRuntimeId=runtime_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError("agent runtime still readable 240s after its delete")
            time.sleep(2)

    def runtime_names():
        names, token = [], None
        while True:
            page = control.list_agent_runtimes(**({"nextToken": token} if token else {}))
            names.extend(r["agentRuntimeName"] for r in page["agentRuntimes"])
            token = page.get("nextToken")
            if not token:
                return names

    # Positive control first: it also waits out the new role becoming assumable.
    made = None
    for attempt in range(8):
        made = _attempt(lambda: create(live_name, live_pool, client_id))
        if made[0] == "ok" or not made[1].startswith("Role validation failed"):
            break
        time.sleep(min(2 ** attempt, 15))
    assert made[0] == "ok", f"the live user pool request was refused: {made!r}"
    runtime_id = made[1]["agentRuntimeId"]
    ctx.on_cleanup(lambda: delete_runtime(runtime_id))
    got = _until(lambda: control.get_agent_runtime(agentRuntimeId=runtime_id),
                 lambda r: r["status"] != "CREATING", budget_s=240, what="runtime settled")
    assert got["status"] == "READY", (
        f"runtime settled at {got['status']!r}: {got.get('failureReason')!r}")
    jwt = got["authorizerConfiguration"]["customJWTAuthorizer"]
    assert jwt["discoveryUrl"] == _discovery(ctx, live_pool), (
        "the runtime reports a discovery URL other than the live pool's")
    assert jwt.get("allowedClients") == [client_id], (
        f"the runtime reports {len(jwt.get('allowedClients') or [])} allowed client(s), expected 1")

    refused = _attempt(lambda: create(dead_name, dead_pool, dead_client))
    if refused[0] == "ok":
        ctx.on_cleanup(lambda rid=refused[1]["agentRuntimeId"]: delete_runtime(rid))
    code, message = refused
    head, _, rest = message.partition(_REQUEST_ID)
    request_id, _, tail = rest.partition(")")
    assert (code, head) == ("ValidationException", _FETCH_FAILED), (
        f"a discovery URL naming a deleted user pool was answered {refused!r}")
    assert _ATTEMPTS.fullmatch(tail), (
        f"the refusal ends {tail!r}, not an SDK attempt count")
    assert _UUID.fullmatch(request_id), (
        f"the refusal names a request id of length {len(request_id)} that is not a UUID")
    names = runtime_names()
    assert dead_name not in names, "the refused request left a runtime listed under its name"
    assert live_name in names, "ListAgentRuntimes omits the live-pool runtime"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
