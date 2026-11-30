"""gateway-response-interceptor-returns-body-past-half-the-lambda-payload-limit."""
from __future__ import annotations

import hashlib
import io
import json
import time
import urllib.parse
import uuid
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-response-interceptor-returns-body-past-half-the-lambda-payload-limit"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_MCP_VERSION = "2025-03-26"
_TOOL = "repeatSeed"
# Each of the interceptor's input and output is about this size, so together they pass the
# 6 MB (6,291,456 bytes) synchronous payload size while each stays under it.
_BLOB_CHARS = 3_300_000

# The tool repeats a caller-chosen seed to a caller-chosen length.
_TOOL_SOURCE = """
def handler(event, context):
    seed = str(event.get("seed", "x"))
    size = int(event.get("size", 0))
    return {"blob": (seed * (size // len(seed) + 1))[:size]}
"""

# The interceptor returns the gateway's body unchanged and appends one block naming the size of
# the text it received, so the caller can tell it ran over the whole body.
_INTERCEPTOR_SOURCE = """
def handler(event, context):
    mcp = event.get("mcp") or {}
    answer = mcp.get("gatewayResponse")
    if not answer:
        return {
            "interceptorOutputVersion": "1.0",
            "mcp": {"transformedGatewayRequest": {"body": (mcp.get("gatewayRequest") or {}).get("body")}},
        }
    body = answer.get("body")
    result = body.get("result") if isinstance(body, dict) else None
    if isinstance(result, dict) and isinstance(result.get("content"), list):
        seen = sum(len(c.get("text", "")) for c in result["content"] if isinstance(c, dict))
        result["content"].append({"type": "text", "text": "intercepted:" + str(seen)})
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {"transformedGatewayResponse": {"statusCode": answer.get("statusCode"), "body": body}},
    }
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _until(ctx, read, done, what: str, *, cap_s: float = 300.0, pause_s: float = 2.0):
    """Read until ``done(value)``; the wait is bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget:.0f}s, last read {value!r}")
        time.sleep(pause_s)
        value = read()
    return value


def _zip(source: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", source)
    return raw.getvalue()


def _trust(principal: str, account: str | None = None) -> str:
    statement = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if account:
        statement["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _function(ctx, lam, logs, name: str, role_arn: str, source: str) -> str:
    """Create a function, retrying only while its new role is not yet assumable."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    def make():
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="fn.handler",
                Code={"ZipFile": _zip(source)},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "assume" in err["Message"]:
                return None
            raise

    arn = _until(ctx, make, bool, f"CreateFunction {name} accepting its role", cap_s=90.0,
                 pause_s=2.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _gateway_gone(ctl, gateway_id: str) -> None:
    """Delete the gateway's targets, then the gateway, waiting until each read is not-found."""
    for page in ctl.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id):
        for item in page.get("items", []):
            _delete_and_wait(
                lambda t=item["targetId"]: ctl.get_gateway_target(
                    gatewayIdentifier=gateway_id, targetId=t),
                lambda t=item["targetId"]: ctl.delete_gateway_target(
                    gatewayIdentifier=gateway_id, targetId=t),
            )
    _delete_and_wait(
        lambda: ctl.get_gateway(gatewayIdentifier=gateway_id),
        lambda: ctl.delete_gateway(gatewayIdentifier=gateway_id),
    )


def _delete_and_wait(get, delete, budget_s: float = 240.0) -> None:
    deadline = time.monotonic() + budget_s
    asked = False
    while True:
        try:
            status = get()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status in ("READY", "FAILED", "UPDATE_UNSUCCESSFUL",
                                    "SYNCHRONIZE_UNSUCCESSFUL"):
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"still {status!r} {budget_s}s into its delete")
        time.sleep(2)


def _signed_post(ctx, url: str, creds, region: str, message: dict) -> tuple[int, str]:
    payload = json.dumps(message).encode()
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_VERSION,
    }
    req = AWSRequest(method="POST", url=url, data=payload, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", region).add_auth(req)
    target, extra = ctx.endpoint_route(url)
    resp = urllib3.PoolManager().request(
        "POST", target, body=payload, headers={**dict(req.headers.items()), **extra},
        retries=False, timeout=60.0,
    )
    return resp.status, resp.data.decode("utf-8", "replace")


def _mcp_url(published: str) -> str:
    """The MCP endpoint: the published URL itself when it has a path, else its /mcp path."""
    parts = urllib.parse.urlsplit(published)
    return published if parts.path.strip("/") else published.rstrip("/") + "/mcp"


def _rpc_body(text: str) -> dict:
    """A JSON-RPC answer sent as plain JSON or as the last SSE data frame."""
    text = text.strip()
    if text.startswith("{"):
        return json.loads(text)
    frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
    assert frames, f"the gateway answer is neither JSON nor SSE data frames: {text[:300]!r}"
    return json.loads(frames[-1])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A RESPONSE interceptor whose input and output are each over half of Lambda's 6 MB
    synchronous payload size still runs, and the caller gets the full tool body plus its addition.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_role = ctx.unique_name("sim2real-xsvc-rbig-fn-")
    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    tool_fn = ctx.unique_name("sim2real-xsvc-rbig-tool-")
    tool_arn = _function(ctx, lam, logs, tool_fn, fn_role_arn, _TOOL_SOURCE)
    hook_fn = ctx.unique_name("sim2real-xsvc-rbig-hook-")
    hook_arn = _function(ctx, lam, logs, hook_fn, fn_role_arn, _INTERCEPTOR_SOURCE)

    gw_role = ctx.unique_name("sim2real-xsvc-rbig-gw-")
    gw_role_arn = iam.create_role(
        RoleName=gw_role,
        AssumeRolePolicyDocument=_trust("bedrock-agentcore.amazonaws.com", account),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=gw_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=gw_role, PolicyName="invoke-functions",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction",
             "Resource": [tool_arn, hook_arn]},
        ]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=gw_role, PolicyName="invoke-functions"),
        "NoSuchEntity",
    ))

    made = ctl.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-rbig-"),
        roleArn=gw_role_arn,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[{
            "interceptor": {"lambda": {"arn": hook_arn}},
            "interceptionPoints": ["RESPONSE"],
            "inputConfiguration": {"passRequestHeaders": False},
        }],
        tags={"sim2real": CHECK},
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _gateway_gone(ctl, gateway_id))
    gw = _until(ctx, lambda: ctl.get_gateway(gatewayIdentifier=gateway_id),
                lambda g: g["status"] in ("READY", "FAILED"), "gateway settled")
    assert gw["status"] == "READY", f"gateway settled at {gw['status']!r}: {gw.get('statusReasons')!r}"
    assert [i["interceptionPoints"] for i in gw.get("interceptorConfigurations", [])] == [
        ["RESPONSE"]
    ], f"GetGateway reports interceptors {gw.get('interceptorConfigurations')!r}"

    target_name = ctx.unique_name("sim2real-rbig-")
    schema = {"inlinePayload": [{
        "name": _TOOL,
        "description": "Return the seed repeated to the given length.",
        "inputSchema": {"type": "object",
                        "properties": {"seed": {"type": "string"}, "size": {"type": "integer"}},
                        "required": ["seed", "size"]},
    }]}

    def add_target():
        try:
            return ctl.create_gateway_target(
                gatewayIdentifier=gateway_id, name=target_name,
                targetConfiguration={"mcp": {"lambda": {"lambdaArn": tool_arn,
                                                        "toolSchema": schema}}},
                credentialProviderConfigurations=[
                    {"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"]
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role or its grant can still be invisible to the gateway's role check.
            if err["Code"] == "ValidationException" and (
                "AssumeRole" in err["Message"] or "lacks permission" in err["Message"]
            ):
                return None
            raise

    target_id = _until(ctx, add_target, bool, "CreateGatewayTarget accepting the role",
                       cap_s=120.0, pause_s=2.0)
    tgt = _until(
        ctx, lambda: ctl.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"),
        "gateway target settled",
    )
    assert tgt["status"] == "READY", f"target settled at {tgt['status']!r}: {tgt.get('statusReasons')!r}"

    raw = data._request_signer._credentials
    creds = raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw
    url = _mcp_url(gw["gatewayUrl"])
    seed = uuid.uuid4().hex[:7]

    def call(call_id: int, size: int):
        return _signed_post(ctx, url, creds, ctx.region, {
            "jsonrpc": "2.0", "id": call_id, "method": "tools/call",
            "params": {"name": f"{target_name}___{_TOOL}", "arguments": {"seed": seed, "size": size}},
        })

    def blocks(text: str, call_id: int) -> list:
        answer = _rpc_body(text)
        assert answer.get("id") == call_id, f"the caller got JSON-RPC id {answer.get('id')!r}"
        assert "result" in answer, f"call {call_id} got no result: {str(answer)[:300]!r}"
        return [c.get("text") for c in answer["result"]["content"]]

    def expect(size: int) -> str:
        return json.dumps({"blob": (seed * (size // len(seed) + 1))[:size]})

    # Positive control at a small size; it also waits out the gateway role's propagation.
    small = _until(ctx, lambda: call(1, 64), lambda r: r[0] == 200 and '"error"' not in r[1],
                   "a small tools/call answered through the interceptor", cap_s=120.0,
                   pause_s=2.0)
    texts = blocks(small[1], 1)
    assert len(texts) == 2 and json.loads(texts[0]) == json.loads(expect(64)), (
        f"the small call returned blocks {[t[:80] for t in texts]!r}"
    )
    assert texts[1] == f"intercepted:{len(texts[0])}", f"the interceptor block was {texts[1]!r}"

    status, text = call(2, _BLOB_CHARS)
    assert status == 200, f"the large call returned HTTP {status}: {text[:300]!r}"
    texts = blocks(text, 2)
    assert len(texts) == 2, f"the large call returned {len(texts)} blocks"
    want = json.loads(expect(_BLOB_CHARS))["blob"]
    got = json.loads(texts[0]).get("blob", "")
    assert hashlib.sha256(got.encode()).hexdigest() == hashlib.sha256(want.encode()).hexdigest(), (
        f"the large body came back as {len(got)} chars, expected {len(want)} chars of the seed"
    )
    assert texts[1] == f"intercepted:{len(texts[0])}", (
        f"the interceptor block was {texts[1]!r}, expected it to count {len(texts[0])} chars"
    )
    assert 2 * len(texts[0]) > 6 * 1024 * 1024, (
        f"the tool text was {len(texts[0])} chars, too small to pass the combined size"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
