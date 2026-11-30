"""gateway-lambda-target-event-is-exactly-the-call-arguments."""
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

CHECK = "gateway-lambda-target-event-is-exactly-the-call-arguments"
GROUP = "gateway-lambda-target"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_TOOL = "describeParcel"
_MCP_VERSION = "2025-03-26"

# The function answers with the event it was handed and the gateway metadata from its client
# context, so the caller reads exactly what the gateway delivered.
_ECHO_SOURCE = '''
import json


def handler(event, context):
    custom = {}
    client_context = getattr(context, "client_context", None)
    if client_context is not None and getattr(client_context, "custom", None):
        custom = dict(client_context.custom)
    return {
        "event": event,
        "toolName": custom.get("bedrockAgentCoreToolName"),
        "gatewayId": custom.get("bedrockAgentCoreGatewayId"),
        "targetId": custom.get("bedrockAgentCoreTargetId"),
    }
'''

_INPUT_SCHEMA = {
    "type": "object",
    "description": "A parcel to describe.",
    "properties": {
        "label": {"type": "string", "description": "The parcel's label."},
        "weight": {"type": "integer", "description": "The weight in grams."},
        "fragile": {"type": "boolean", "description": "Whether the parcel is fragile."},
        "stops": {
            "type": "array",
            "description": "The depots the parcel passes.",
            "items": {"type": "string"},
        },
    },
    "required": ["label"],
}


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway tools/call hands its Lambda target an event that is exactly the call's arguments,
    types intact and no omitted property filled in, with the qualified tool name in its context.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_name = ctx.unique_name("sim2real-xsvc-echo-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{fn_name}"
    fn_role = _make_role(ctx, iam, "lambda.amazonaws.com", None, account)
    gw_role = _make_role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        account,
    )
    _make_function(ctx, awslambda, fn_name, fn_role, _ECHO_SOURCE)

    gateway_id, gateway_url = _make_gateway(ctx, control, gw_role)
    target_name = ctx.unique_name("sim2real-tgt-")[:40]
    target_id = _make_target(ctx, control, gateway_id, target_name, fn_arn)
    qualified = f"{target_name}___{_TOOL}"

    endpoint = _mcp_endpoint(gateway_url)
    creds = _signing_credentials(agentcore)

    listed = _mcp(ctx, endpoint, creds, "tools/list", {})
    names = sorted(t["name"] for t in listed["result"]["tools"])
    assert qualified in names, f"tools/list does not offer {qualified!r}; it offered {names!r}"

    full = {"label": "blue-box", "weight": 1250, "fragile": True, "stops": ["north", "east"]}
    answer = _tool_answer(_mcp(ctx, endpoint, creds, "tools/call", {"name": qualified, "arguments": full}))
    assert answer["event"] == full, (
        f"the target's event was {answer['event']!r}, expected exactly the arguments {full!r}"
    )
    assert type(answer["event"]["weight"]) is int and answer["event"]["fragile"] is True, (
        f"argument types changed on the way to the target: {answer['event']!r}"
    )
    assert answer["toolName"] == qualified, (
        f"client context names tool {answer['toolName']!r}, expected {qualified!r}"
    )
    assert answer["gatewayId"] == gateway_id and answer["targetId"] == target_id, (
        "client context gateway/target ids match the called ones: "
        f"{answer['gatewayId'] == gateway_id}/{answer['targetId'] == target_id}, expected True/True"
    )

    partial = {"label": "red-tube"}
    answer = _tool_answer(
        _mcp(ctx, endpoint, creds, "tools/call", {"name": qualified, "arguments": partial})
    )
    assert answer["event"] == partial, (
        f"with only the required property sent, the target's event was {answer['event']!r}, "
        f"expected exactly {partial!r}"
    )


def _tool_answer(reply):
    """The JSON object the target returned, read from the tools/call result's text content."""
    assert "error" not in reply, f"tools/call answered a JSON-RPC error: {reply['error']!r}"
    result = reply["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    texts = [c["text"] for c in result["content"] if c.get("type") == "text"]
    assert len(texts) == 1, f"expected one text content item, got {result['content']!r}"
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
            RoleName=name, PolicyName="invoke",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        )
        ctx.on_cleanup(_remove(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity"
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


def _make_gateway(ctx, control, role_arn):
    name = ctx.unique_name("sim2real-xsvc-gw-")[:48]
    made = control.create_gateway(
        name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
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
        "description": "Describe a parcel from its label and optional details.",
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
