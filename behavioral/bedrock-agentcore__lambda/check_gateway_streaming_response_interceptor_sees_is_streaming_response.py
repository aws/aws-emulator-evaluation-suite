"""gateway-streaming-response-interceptor-sees-is-streaming-response."""
from __future__ import annotations

import io
import json
import time
import zipfile
from urllib.parse import urlparse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-streaming-response-interceptor-sees-is-streaming-response"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_TOOL = "lookupStation"
_MCP_VERSION = "2025-03-26"

_TARGET_SOURCE = '''
def handler(event, context):
    return {"station": event["code"], "open": True}
'''

# The RESPONSE interceptor marks its own function with the isStreamingResponse value of each
# tools/call invocation, and rewrites a complete result into a report of that value.
_INTERCEPTOR_SOURCE = '''
import json

import boto3

_LAMBDA = getattr(boto3, "client")("lambda")


def handler(event, context):
    mcp = event["mcp"]
    response = mcp.get("gatewayResponse") or {}
    body = response.get("body")
    request_body = mcp["gatewayRequest"]["body"]
    out = {}
    if "statusCode" in response:
        out["statusCode"] = response["statusCode"]
    if request_body.get("method") == "tools/call":
        flag = response.get("isStreamingResponse", "missing")
        code = request_body["params"]["arguments"]["code"]
        _LAMBDA.tag_resource(
            Resource=context.invoked_function_arn, Tags={"seen-" + code + "-" + str(flag): "yes"}
        )
        if isinstance(body, dict) and "result" in body:
            report = json.dumps({"flag": flag})
            body = {"jsonrpc": "2.0", "id": body.get("id"),
                    "result": {"content": [{"type": "text", "text": report}]}}
    out["body"] = body
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": out}}
'''

_INPUT_SCHEMA = {
    "type": "object",
    "description": "The station to look up.",
    "properties": {"code": {"type": "string", "description": "The station code."}},
    "required": ["code"],
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """On a gateway with response streaming enabled, the RESPONSE interceptor Lambda sees
    isStreamingResponse true for a tools/call the client takes as SSE, unlike a buffered call.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-mcp-streaming.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    target_fn = ctx.unique_name("sim2real-xsvc-stn-")[:64]
    hook_fn = ctx.unique_name("sim2real-xsvc-rsp-")[:64]
    target_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{target_fn}"
    hook_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{hook_fn}"
    fn_role = _make_role(
        ctx, iam, "lambda.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": hook_arn}, account,
    )
    gw_role = _make_role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [target_arn, hook_arn]},
        account,
    )
    _make_function(ctx, awslambda, target_fn, fn_role, _TARGET_SOURCE)
    _make_function(ctx, awslambda, hook_fn, fn_role, _INTERCEPTOR_SOURCE)

    gateway_id, gateway_url = _make_gateway(
        ctx, control, gw_role,
        protocolConfiguration={"mcp": {"streamingConfiguration": {"enableResponseStreaming": True}}},
        interceptorConfigurations=[{
            "interceptor": {"lambda": {"arn": hook_arn}},
            "interceptionPoints": ["RESPONSE"],
            "inputConfiguration": {"passRequestHeaders": False},
        }],
    )
    stored = control.get_gateway(gatewayIdentifier=gateway_id)["protocolConfiguration"]
    assert stored["mcp"]["streamingConfiguration"] == {"enableResponseStreaming": True}, (
        f"the gateway stored protocolConfiguration {stored!r}, expected streaming enabled"
    )
    target_name = ctx.unique_name("sim2real-tgt-")[:40]
    _make_target(ctx, control, gateway_id, target_name, target_arn)
    qualified = f"{target_name}___{_TOOL}"
    endpoint = _mcp_endpoint(gateway_url)
    creds = _signing_credentials(agentcore)

    streamed_code = "pier-" + ctx.unique_name("")[-8:]
    media, reply = _mcp(ctx, endpoint, creds, "tools/call",
                        {"name": qualified, "arguments": {"code": streamed_code}},
                        accept="application/json, text/event-stream")
    assert media == "text/event-stream", f"the SSE-accepting call was answered as {media!r}"
    assert "error" not in reply and "result" in reply, (
        f"the streamed call's last event is not a tools/call result: {reply!r}"
    )

    buffered_code = "dock-" + ctx.unique_name("")[-8:]
    media, reply = _mcp(ctx, endpoint, creds, "tools/call",
                        {"name": qualified, "arguments": {"code": buffered_code}},
                        accept="application/json")
    assert media == "application/json", f"the JSON-only call was answered as {media!r}"
    assert _report(reply) == {"flag": False}, (
        f"the buffered call's rewritten result is {reply['result']!r}, expected flag false"
    )

    # Read at Lambda which isStreamingResponse values each call's interceptor invocations carried.
    marks = _wait_for(
        lambda: _flags(awslambda, hook_arn),
        lambda m: streamed_code in m and buffered_code in m,
        "the interceptor's marks for both calls", budget_s=_budget(ctx, 60),
    )
    assert marks[streamed_code] == {"True"}, (
        f"the streamed call's interceptor saw isStreamingResponse {sorted(marks[streamed_code])!r}, "
        "expected only True"
    )
    assert marks[buffered_code] == {"False"}, (
        f"the buffered call's interceptor saw isStreamingResponse {sorted(marks[buffered_code])!r}, "
        "expected only False"
    )


def _flags(awslambda, fn_arn):
    """For each call code, the isStreamingResponse values the interceptor marked."""
    seen = {}
    for key in awslambda.list_tags(Resource=fn_arn)["Tags"]:
        if key.startswith("seen-"):
            code, _, flag = key[len("seen-"):].rpartition("-")
            seen.setdefault(code, set()).add(flag)
    return seen


def _report(reply):
    """The interceptor's report, read from the rewritten tools/call result."""
    assert "error" not in reply, f"tools/call answered a JSON-RPC error: {reply['error']!r}"
    texts = [c["text"] for c in reply["result"]["content"] if c.get("type") == "text"]
    assert len(texts) == 1, f"expected one text item in the result, got {reply['result']!r}"
    return json.loads(texts[0])


def _remove(undo, *gone_codes):
    """A teardown that treats only the listed codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _wait_for(read, done, what, *, budget_s=240.0):
    """Poll ``read`` until ``done`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)
        value = read()
    return value


def _make_role(ctx, iam, principal, statement, account):
    name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": principal},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_remove(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statement is not None:
        iam.put_role_policy(
            RoleName=name, PolicyName="grant",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        )
        ctx.on_cleanup(_remove(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"
        ))
    return arn


def _make_function(ctx, awslambda, name, role_arn, source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    code = buf.getvalue()
    for attempt in range(10):
        try:
            awslambda.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="app.handler",
                Code={"ZipFile": code}, Timeout=15, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new execution role can take a few seconds before Lambda may assume it.
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            if attempt == 9 or _time_left(ctx, 60) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_remove(
        lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException"
    ))
    state = _wait_for(
        lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s != "Pending", f"function {name} leaving Pending", budget_s=_budget(ctx, 90),
    )
    assert state == "Active", f"function {name} settled in {state!r}, expected 'Active'"


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 30.0))


def _make_gateway(ctx, control, role_arn, **extra):
    name = ctx.unique_name("sim2real-xsvc-gw-")[:48]
    made = control.create_gateway(
        name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
        tags={"sim2real": CHECK}, **extra,
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _delete_gateway(ctx, control, gateway_id))
    status = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"), "gateway leaving CREATING",
        budget_s=_budget(ctx, 180),
    )
    assert status == "READY", f"gateway settled in {status!r}, expected 'READY'"
    assert not (bad := ctx.published_url_mismatch(made["gatewayUrl"])), bad
    return gateway_id, ctx.endpoint_url(made["gatewayUrl"])


def _make_target(ctx, control, gateway_id, target_name, fn_arn):
    config = {"mcp": {"lambda": {"lambdaArn": fn_arn, "toolSchema": {"inlinePayload": [{
        "name": _TOOL,
        "description": "Look up a station by its code.",
        "inputSchema": _INPUT_SCHEMA,
    }]}}}}
    for attempt in range(10):
        try:
            made = control.create_gateway_target(
                gatewayIdentifier=gateway_id, name=target_name, targetConfiguration=config,
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )
            break
        except ClientError as exc:
            # The gateway re-checks that it can assume its new role; trust can lag briefly.
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "AssumeRole" not in msg:
                raise
            if attempt == 9 or _time_left(ctx, 60) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    target_id = made["targetId"]
    status = _wait_for(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"), "target leaving CREATING",
        budget_s=_budget(ctx, 180),
    )
    assert status == "READY", f"gateway target settled in {status!r}, expected 'READY'"
    return target_id


def _gone_after(ctx, read, delete, what):
    """Delete once the resource is settled, then poll until reading it says not found."""
    deadline = time.monotonic() + max(20.0, _time_left(ctx, 300) - 10)
    sent = False
    while True:
        try:
            status = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
                sent = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                if exc.response["Error"]["Code"] != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: {what} still reads {status!r}")
        time.sleep(2)


def _delete_gateway(ctx, control, gateway_id):
    try:
        items = [
            t["targetId"]
            for page in control.get_paginator("list_gateway_targets").paginate(
                gatewayIdentifier=gateway_id
            )
            for t in page["items"]
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in items:
        _gone_after(
            ctx,
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t)["status"],
            lambda t=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            f"gateway target {tid}",
        )
    _gone_after(
        ctx,
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
    )


def _mcp_endpoint(gateway_url):
    """The gateway's MCP path: the published URL when it already ends in /mcp, else under it."""
    base = gateway_url.rstrip("/")
    return base if urlparse(base).path.endswith("/mcp") else base + "/mcp"


def _signing_credentials(client):
    """Frozen credentials of a ctx client, so the hand-signed calls use the check's principal."""
    raw = client._request_signer._credentials
    return raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw


def _mcp(ctx, endpoint, creds, method, params, *, accept="application/json, text/event-stream"):
    """One SigV4-signed JSON-RPC request to the gateway's MCP endpoint.

    Returns the response's media type and its last JSON-RPC message, read from JSON or SSE frames.
    """
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
    headers = {
        "Content-Type": "application/json",
        "Accept": accept,
        "MCP-Protocol-Version": _MCP_VERSION,
    }
    signed = AWSRequest(method="POST", url=endpoint, data=body, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(signed)
    resp = requests.post(
        endpoint, data=body, headers=dict(signed.headers.items()),
        verify=ctx.http_verify, timeout=60,
    )
    assert resp.status_code == 200, f"MCP {method} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    media = resp.headers.get("Content-Type", "").split(";")[0].strip().lower()
    text = resp.text.strip()
    if media == "application/json":
        return media, json.loads(text)
    frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
    assert frames, f"MCP {method} answered {media!r} with no SSE data frames: {text[:300]!r}"
    return media, json.loads(frames[-1])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
