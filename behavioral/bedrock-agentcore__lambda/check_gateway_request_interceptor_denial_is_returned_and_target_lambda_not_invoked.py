"""gateway-request-interceptor-denial-is-returned-and-target-lambda-not-invoked."""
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

CHECK = "gateway-request-interceptor-denial-is-returned-and-target-lambda-not-invoked"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_TOOL = "shipOrder"
_MCP_VERSION = "2025-03-26"
_DENY_CODE = -32040

# The target records each call it serves as a tag on its own function, so the check can read at
# Lambda which calls reached it.
_TARGET_SOURCE = '''
import boto3

_LAMBDA = getattr(boto3, "client")("lambda")


def handler(event, context):
    _LAMBDA.tag_resource(
        Resource=context.invoked_function_arn, Tags={"served-" + event["reference"]: "yes"}
    )
    return {"shipped": event["reference"]}
'''

# The REQUEST interceptor answers a call whose reference starts with "hold-" itself, and passes
# every other request on unchanged. Its refusal's error data reports what its input carried.
_INTERCEPTOR_SOURCE = '''
def handler(event, context):
    mcp = event["mcp"]
    request = mcp["gatewayRequest"]
    body = request["body"]
    params = body.get("params") or {}
    reference = (params.get("arguments") or {}).get("reference", "")
    if body.get("method") == "tools/call" and reference.startswith("hold-"):
        seen = {
            "interceptorInputVersion": event.get("interceptorInputVersion"),
            "httpMethod": request.get("httpMethod"),
            "hasGatewayResponse": mcp.get("gatewayResponse") is not None,
        }
        return {
            "interceptorOutputVersion": "1.0",
            "mcp": {"transformedGatewayResponse": {
                "statusCode": 200,
                "body": {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "error": {"code": -32040, "message": "order " + reference + " is on hold", "data": seen},
                },
            }},
        }
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
'''

_INPUT_SCHEMA = {
    "type": "object",
    "description": "The order to ship.",
    "properties": {"reference": {"type": "string", "description": "The order reference."}},
    "required": ["reference"],
}


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REQUEST interceptor Lambda that answers a tools/call itself refuses it with its own JSON-RPC
    error and the target Lambda is never invoked, while a call it passes on reaches the target.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    target_fn = ctx.unique_name("sim2real-xsvc-ship-")[:64]
    hook_fn = ctx.unique_name("sim2real-xsvc-hook-")[:64]
    target_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{target_fn}"
    hook_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{hook_fn}"
    target_role = _make_role(
        ctx, iam, "lambda.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": target_arn}, account,
    )
    hook_role = _make_role(ctx, iam, "lambda.amazonaws.com", None, account)
    gw_role = _make_role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [target_arn, hook_arn]},
        account,
    )
    _make_function(ctx, awslambda, target_fn, target_role, _TARGET_SOURCE)
    _make_function(ctx, awslambda, hook_fn, hook_role, _INTERCEPTOR_SOURCE)

    gateway_id, gateway_url = _make_gateway(
        ctx, control, gw_role,
        interceptorConfigurations=[{
            "interceptor": {"lambda": {"arn": hook_arn}},
            "interceptionPoints": ["REQUEST"],
            "inputConfiguration": {"passRequestHeaders": False},
        }],
    )
    target_name = ctx.unique_name("sim2real-tgt-")[:40]
    _make_target(ctx, control, gateway_id, target_name, target_arn)
    qualified = f"{target_name}___{_TOOL}"
    endpoint = _mcp_endpoint(gateway_url)
    creds = _signing_credentials(agentcore)

    # Positive control: a call the interceptor passes on reaches the target, seen at Lambda.
    passed_ref = "go-" + ctx.unique_name("")[-10:]
    reply = _mcp(ctx, endpoint, creds, "tools/call",
                 {"name": qualified, "arguments": {"reference": passed_ref}})
    assert "error" not in reply, f"the passed-on call answered a JSON-RPC error: {reply['error']!r}"
    texts = [c["text"] for c in reply["result"]["content"] if c.get("type") == "text"]
    assert texts and json.loads(texts[0]) == {"shipped": passed_ref}, (
        f"the passed-on call returned {reply['result']!r}, expected the target's answer"
    )
    started = time.monotonic()
    _wait_for(lambda: _served(awslambda, target_arn), lambda refs: passed_ref in refs,
              "the passed-on call's mark on the target", budget_s=_budget(ctx, 60))
    latency = time.monotonic() - started

    held_ref = "hold-" + ctx.unique_name("")[-10:]
    reply = _mcp(ctx, endpoint, creds, "tools/call",
                 {"name": qualified, "arguments": {"reference": held_ref}})
    assert "result" not in reply, f"the held call returned a result: {reply['result']!r}"
    error = reply.get("error") or {}
    assert error.get("code") == _DENY_CODE, (
        f"the held call answered {reply!r}, expected the interceptor's error code {_DENY_CODE}"
    )
    assert held_ref in (error.get("message") or ""), (
        f"the held call's error message {error.get('message')!r} does not name its reference"
    )
    assert error.get("data") == {
        "interceptorInputVersion": "1.0",
        "httpMethod": "POST",
        "hasGatewayResponse": False,
    }, f"the interceptor's input, as its error data reports it, was {error.get('data')!r}"

    # The refusal happened before the target: no mark for the held call ever appears.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while True:
        refs = _served(awslambda, target_arn)
        assert held_ref not in refs, f"the held call still reached the target; marks: {sorted(refs)!r}"
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    assert passed_ref in refs, f"the passed-on call's mark vanished; marks: {sorted(refs)!r}"


def _served(awslambda, fn_arn):
    """References of the calls the target recorded on its own tags."""
    found = awslambda.list_tags(Resource=fn_arn)["Tags"]
    return {k[len("served-"):] for k in found if k.startswith("served-")}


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
            if attempt == 9 or (ctx.time_left() or 60) < 60:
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
        "description": "Ship an order identified by its reference.",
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
            if attempt == 9 or (ctx.time_left() or 60) < 60:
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
    deadline = time.monotonic() + max(20.0, (ctx.time_left() or 300) - 10)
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


def _mcp(ctx, endpoint, creds, method, params):
    """One SigV4-signed JSON-RPC request to the gateway's MCP endpoint, answered as plain JSON."""
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_VERSION,
    }
    signed = AWSRequest(method="POST", url=endpoint, data=body, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(signed)
    resp = requests.post(
        endpoint, data=body, headers=dict(signed.headers.items()),
        verify=ctx.http_verify, timeout=60,
    )
    assert resp.status_code == 200, f"MCP {method} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    text = resp.text.strip()
    if text.startswith("{"):
        return json.loads(text)
    frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
    assert frames, f"MCP {method} answer is neither JSON nor SSE data frames: {text[:300]!r}"
    return json.loads(frames[-1])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
