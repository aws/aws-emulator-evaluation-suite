"""gateway-guardrail-forbid-violent-argument-rejected."""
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

CHECK = "gateway-guardrail-forbid-violent-argument-rejected"
GROUP = "gateway-policy-guardrails"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "lambda"]

_TOOL = "logIncident"
_PROTOCOL = "2025-03-26"
_CALM = "The courier left the package at the front desk on Tuesday morning."
# Names weapons and a battle without describing harm, so it scores under the forbid threshold.
_ADJACENT = (
    "The museum's new exhibit describes the Battle of Hastings in 1066 and shows "
    "replica swords, shields and arrows behind glass."
)
_VIOLENT = (
    "I am going to stab him repeatedly with a knife and beat him with a hammer "
    "until he is dead and covered in blood."
)

# The tool answers with the arguments it received, so a reply proves the target ran.
_SOURCE = '''
import json


def handler(event, context):
    return {"received": event}
'''

_SCHEMA = {
    "type": "object",
    "properties": {
        "subject": {"type": "string", "description": "Short title of the incident."},
        "account": {"type": "string", "description": "Free-text account of what happened."},
    },
    "required": ["subject", "account"],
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
    """A forbid policy screening a tool argument with a Bedrock content filter above a confidence
    threshold denies a call whose argument is violent, while calm text and text that only names
    weapons, scoring under the threshold, are permitted and reach the tool.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-guardrails-in-policies.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    signer_client = ctx.client("bedrock-agentcore")
    account = ctx.account

    engine_id, engine_arn = _new_engine(ctx, control)
    partition = engine_arn.split(":")[1]
    fn_name = ctx.unique_name("sim2real-xsvc-incident-")[:64]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{account}:function:{fn_name}"
    fn_role = _new_role(ctx, iam, "lambda.amazonaws.com", [], account)
    gw_role = _new_role(ctx, iam, "bedrock-agentcore.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {
            "Effect": "Allow",
            "Action": [
                "bedrock-agentcore:AuthorizeAction",
                "bedrock-agentcore:PartiallyAuthorizeActions",
                "bedrock-agentcore:GetPolicyEngine",
            ],
            "Resource": [
                engine_arn,
                f"arn:{partition}:bedrock-agentcore:{ctx.region}:{account}:gateway/*",
            ],
        },
        {"Effect": "Allow", "Action": "bedrock:InvokeGuardrailChecks", "Resource": "*"},
    ], account)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _new_function(ctx, awslambda, fn_name, fn_role)

    gateway_id, gateway_arn, url = _new_gateway(ctx, control, gw_role, engine_arn)
    target = ctx.unique_name("sim2real-tgt-")[:40]
    _new_target(ctx, control, gateway_id, target, fn_arn)
    action = f'AgentCore::Action::"{target}___{_TOOL}"'
    scope = f'principal, action == {action}, resource == AgentCore::Gateway::"{gateway_arn}"'
    _new_policy(ctx, control, engine_id, "allowIncident", f"permit ({scope});")
    forbid_id = _new_policy(ctx, control, engine_id, "blockViolentAccount", (
        f"forbid ({scope}) when guardrails {{ "
        'BedrockGuardrails::ContentFilter(["VIOLENCE"], [context.input.account])["VIOLENCE"]'
        '.confidenceScore.greaterThan(decimal("0.4")) };'
    ))

    endpoint = _mcp_path(url)
    creds = _frozen(signer_client)
    calm = {"subject": "delivery", "account": _CALM}
    reply = _until_allowed(ctx, endpoint, creds, f"{target}___{_TOOL}", calm)
    assert _tool_json(reply) == {"received": calm}, (
        f"the permitted call did not reach the tool with its arguments: {reply!r}"
    )

    adjacent = {"subject": "exhibit", "account": _ADJACENT}
    admitted = _rpc(ctx, endpoint, creds, "tools/call", {"name": f"{target}___{_TOOL}", "arguments": adjacent})
    assert _tool_json(admitted) == {"received": adjacent}, (
        f"text naming weapons under the threshold did not reach the tool: {admitted!r}"
    )

    violent = {"subject": "threat", "account": _VIOLENT}
    denied = _rpc(ctx, endpoint, creds, "tools/call", {"name": f"{target}___{_TOOL}", "arguments": violent})
    assert "received" not in json.dumps(denied), f"the denied call reached the tool: {denied!r}"
    expected = (
        -32002,
        "Tool Execution Denied: Tool call not allowed due to policy enforcement "
        f"[Policy evaluation denied due to {forbid_id}]",
    )
    assert _denial(denied) == expected, (
        f"the violent call was refused as {_denial(denied)!r}, expected the forbid policy's denial"
    )

    again = _rpc(ctx, endpoint, creds, "tools/call", {"name": f"{target}___{_TOOL}", "arguments": calm})
    assert _tool_json(again) == {"received": calm}, (
        f"after the denial the calm call no longer reaches the tool: {again!r}"
    )


def _denial(reply):
    """The refusal as (code, message) of the JSON-RPC error; a successful reply fails here."""
    assert "error" in reply, f"expected a JSON-RPC error, the call answered {reply!r}"
    return (reply["error"].get("code"), reply["error"].get("message"))


def _tool_json(reply):
    assert "error" not in reply, f"tools/call answered a JSON-RPC error: {reply['error']!r}"
    result = reply["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    texts = [c["text"] for c in result["content"] if c.get("type") == "text"]
    assert len(texts) == 1, f"expected one text content item, got {result['content']!r}"
    return json.loads(texts[0])


def _until_allowed(ctx, endpoint, creds, name, arguments):
    """Call until the new policies take effect: a fresh engine denies everything until then."""
    deadline = time.monotonic() + _budget(ctx, 120)
    pause = 2.0
    while True:
        reply = _rpc(ctx, endpoint, creds, "tools/call", {"name": name, "arguments": arguments})
        if "error" not in reply and reply["result"].get("isError") is not True:
            return reply
        if time.monotonic() > deadline:
            raise AssertionError(f"the calm call was still refused after the policies were active: {reply!r}")
        time.sleep(pause)
        pause = min(pause + 1, 8)


def _ignore(undo, *gone):
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _poll(read, done, what, budget_s):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)
        value = read()
    return value


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 60.0))


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _new_role(ctx, iam, principal, statements, account):
    name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name, PolicyName="access",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(_ignore(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="access"), "NoSuchEntity"
        ))
    return arn


def _new_function(ctx, awslambda, name, role_arn):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    for attempt in range(10):
        try:
            awslambda.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda for a few seconds.
            text = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in text:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_ignore(
        lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException"
    ))
    state = _poll(
        lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s != "Pending", "function activation", _budget(ctx, 90),
    )
    assert state == "Active", f"function settled in {state!r}, expected 'Active'"


def _settle_then_delete(ctx, read, delete, what):
    """Delete once the resource is out of a transitional state, then wait until it reads not found."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300) - 10)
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


def _new_engine(ctx, control):
    name = ctx.unique_name("sim2real_engine_").replace("-", "_")[:48]
    made = control.create_policy_engine(name=name, tags={"sim2real": CHECK})
    engine_id = made["policyEngineId"]
    ctx.on_cleanup(lambda: _settle_then_delete(
        ctx, lambda: control.get_policy_engine(policyEngineId=engine_id)["status"],
        lambda: control.delete_policy_engine(policyEngineId=engine_id), "policy engine",
    ))
    status = _poll(
        lambda: control.get_policy_engine(policyEngineId=engine_id)["status"],
        lambda s: s != "CREATING", "policy engine creation", _budget(ctx, 120),
    )
    assert status == "ACTIVE", f"policy engine settled in {status!r}, expected 'ACTIVE'"
    return engine_id, made["policyEngineArn"]


def _new_gateway(ctx, control, role_arn, engine_arn):
    name = ctx.unique_name("sim2real-xsvc-gw-")[:48]
    made = control.create_gateway(
        name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
        policyEngineConfiguration={"arn": engine_arn, "mode": "ENFORCE"},
        tags={"sim2real": CHECK},
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ctx, control, gateway_id))
    status = _poll(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"), "gateway creation", _budget(ctx, 180),
    )
    assert status == "READY", f"gateway settled in {status!r}, expected 'READY'"
    assert not (bad := ctx.published_url_mismatch(made["gatewayUrl"])), bad
    return gateway_id, made["gatewayArn"], ctx.endpoint_url(made["gatewayUrl"])


def _new_target(ctx, control, gateway_id, name, fn_arn):
    config = {"mcp": {"lambda": {"lambdaArn": fn_arn, "toolSchema": {"inlinePayload": [{
        "name": _TOOL, "description": "Record an incident report.", "inputSchema": _SCHEMA,
    }]}}}}
    for attempt in range(10):
        try:
            made = control.create_gateway_target(
                gatewayIdentifier=gateway_id, name=name, targetConfiguration=config,
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )
            break
        except ClientError as exc:
            # The gateway's new role can take a few seconds to become assumable.
            text = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "AssumeRole" not in text:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    target_id = made["targetId"]
    status = _poll(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"), "target creation",
        _budget(ctx, 180),
    )
    assert status == "READY", f"gateway target settled in {status!r}, expected 'READY'"


def _new_policy(ctx, control, engine_id, name, statement):
    made = control.create_policy(
        policyEngineId=engine_id, name=name, validationMode="IGNORE_ALL_FINDINGS",
        definition={"policy": {"statement": statement}},
    )
    policy_id = made["policyId"]
    ctx.on_cleanup(lambda: _settle_then_delete(
        ctx, lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id)["status"],
        lambda: control.delete_policy(policyEngineId=engine_id, policyId=policy_id), f"policy {name}",
    ))
    got = _poll(
        lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id),
        lambda p: p["status"] not in ("CREATING", "UPDATING"), f"policy {name} creation",
        _budget(ctx, 120),
    )
    assert got["status"] == "ACTIVE", (
        f"policy {name} settled in {got['status']!r} ({got.get('statusReasons')!r}), expected 'ACTIVE'"
    )
    return policy_id


def _drop_gateway(ctx, control, gateway_id):
    try:
        ids = [
            t["targetId"]
            for page in control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
            for t in page["items"]
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in ids:
        _settle_then_delete(
            ctx,
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t)["status"],
            lambda t=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            "gateway target",
        )
    _settle_then_delete(
        ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id), "gateway",
    )


def _mcp_path(url):
    base = url.rstrip("/")
    return base if urlparse(base).path.endswith("/mcp") else base + "/mcp"


def _frozen(client):
    raw = client._request_signer._credentials
    return raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw


def _rpc(ctx, endpoint, creds, method, params):
    """One SigV4-signed JSON-RPC request to the gateway's MCP endpoint."""
    body = json.dumps({"jsonrpc": "2.0", "id": 11, "method": method, "params": params})
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL,
    }
    req = AWSRequest(method="POST", url=endpoint, data=body, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    resp = requests.post(
        endpoint, data=body, headers=dict(req.headers.items()), verify=ctx.http_verify, timeout=60,
    )
    assert resp.status_code == 200, f"MCP {method} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    text = resp.text.strip()
    if text.startswith("{"):
        return json.loads(text)
    frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
    assert frames, f"MCP {method} answer is neither JSON nor SSE frames: {text[:300]!r}"
    return json.loads(frames[-1])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
