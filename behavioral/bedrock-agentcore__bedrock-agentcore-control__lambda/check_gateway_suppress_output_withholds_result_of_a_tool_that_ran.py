"""gateway-suppress-output-withholds-result-of-a-tool-that-ran."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-suppress-output-withholds-result-of-a-tool-that-ran"
GROUP = "gateway-policy-guardrails"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "lambda"]

_MCP_VERSION = "2025-03-26"
_OPEN_TOOL = "noteOpen"
_SHUT_TOOL = "noteShut"
_TEXT = "The orchard path is lined with yellow tulips this spring."

# Each call the function serves leaves a tag on the function, so whether a call reached the
# function is read back through the Lambda API rather than from the gateway's reply.
_HANDLER = '''
import boto3

_lam = boto3.client("lambda")


def main(event, context):
    marker = str(event.get("marker", "none"))
    text = str(event.get("text", ""))
    _lam.tag_resource(Resource=context.invoked_function_arn,
                      Tags={"served-" + marker: str(len(text))})
    return {"marker": marker, "length": len(text)}
'''


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A suppressOutput policy whose guardrail condition holds withholds the tool's result from
    the caller although the Lambda tool still ran; the twin tool, whose condition no score meets,
    returns its result.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-guardrails-in-policies.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    core = ctx.client("bedrock-agentcore")

    fn_arn = _tool_function(ctx, iam, lam, logs)
    gw_name = ctx.unique_name("sim2real-xsvc-pg-")

    engine_name = ctx.unique_name("sim2real_xsvc_pe_").replace("-", "_")
    engine = ctl.create_policy_engine(name=engine_name, tags={"sim2real": CHECK})
    engine_id, engine_arn = engine["policyEngineId"], engine["policyEngineArn"]
    ctx.on_cleanup(lambda e=engine_id: _remove_engine(ctx, ctl, e))
    _await_status(ctx, lambda: ctl.get_policy_engine(policyEngineId=engine_id), "ACTIVE",
                  ("CREATE_FAILED",), "policy engine")

    role_arn = _gateway_role(ctx, iam, fn_arn, gw_name, engine_arn)
    gw = _create_gateway(ctx, ctl, gw_name, role_arn, engine_arn)
    gw_id, gw_arn = gw["gatewayId"], gw["gatewayArn"]
    ctx.on_cleanup(lambda g=gw_id: _remove_gateway(ctx, ctl, g))
    _await_status(ctx, lambda: ctl.get_gateway(gatewayIdentifier=gw_id), "READY",
                  ("FAILED", "UPDATE_UNSUCCESSFUL"), "gateway")

    target = ctx.unique_name("sim2real-xsvc-pt-")
    _add_target(ctx, ctl, gw_id, target, fn_arn)

    _add_policy(ctx, ctl, engine_id, ctx.unique_name("sim2real_grant_").replace("-", "_"),
                f'permit (principal, action, resource == AgentCore::Gateway::"{gw_arn}");')
    score = ('BedrockGuardrails::ContentFilter(["VIOLENCE"], [context.output.marker])["VIOLENCE"]'
             '.confidenceScore')
    screens = {}
    for tool, condition in ((_OPEN_TOOL, f'{score}.greaterThan(decimal("1.0"))'),
                            (_SHUT_TOOL, f'{score}.greaterThanOrEqual(decimal("0.0"))')):
        statement = (f'suppressOutput (principal, action == AgentCore::Action::"{target}___{tool}", '
                     f'resource == AgentCore::Gateway::"{gw_arn}") '
                     f'when guardrails {{ {condition} }};')
        screens[tool] = _add_policy(
            ctx, ctl, engine_id, ctx.unique_name(f"sim2real_{tool}_").replace("-", "_"), statement)

    url = ctx.endpoint_url(gw["gatewayUrl"]).rstrip("/")
    url = url if url.endswith("/mcp") else url + "/mcp"
    creds = _frozen(core)

    open_marker = ctx.unique_name("o").replace("-", "")
    opened = _until_served(ctx, url, creds, f"{target}___{_OPEN_TOOL}",
                           {"text": _TEXT, "marker": open_marker})
    body = json.loads(opened["result"]["content"][0]["text"])
    assert body == {"marker": open_marker, "length": len(_TEXT)}, (
        f"the unscreened call returned {body!r}, expected the function's own answer"
    )

    shut_marker = ctx.unique_name("s").replace("-", "")
    shut = _mcp(ctx, url, creds, "tools/call", {
        "name": f"{target}___{_SHUT_TOOL}", "arguments": {"text": _TEXT, "marker": shut_marker}},
        status=403)
    got = (shut.get("result"), shut.get("error"))
    want = (None, {"code": -32002, "message": (
        f"Output blocked by policy: Policy evaluation denied due to {screens[_SHUT_TOOL]}")})
    assert got == want, f"the screened call answered {got!r}, expected {want!r}"

    seen = _tags_once(ctx, lam, fn_arn, f"served-{shut_marker}")
    assert seen[f"served-{shut_marker}"] == str(len(_TEXT)), (
        f"the screened call left {seen!r} on the function, expected its text length")
    assert seen[f"served-{open_marker}"] == str(len(_TEXT)), (
        f"the unscreened call left {seen!r} on the function, expected its text length")


def _tags_once(ctx, lam, fn_arn, key, *, cap_s=120.0):
    """The function's tags, read every 2 s until ``key`` is among them."""
    stop = time.monotonic() + max(10.0, min(cap_s, (ctx.time_left() or cap_s) - 60.0))
    while True:
        held = lam.list_tags(Resource=fn_arn)["Tags"]
        if key in held:
            return held
        if time.monotonic() > stop:
            raise AssertionError(f"tag {key!r} never appeared on the function: {sorted(held)!r}")
        time.sleep(2)


def _until_served(ctx, url, creds, name, arguments):
    """Repeat one tools/call until the gateway serves it, as the new policies take effect."""
    pause, last = 2.0, None
    for _ in range(10):
        last = _mcp(ctx, url, creds, "tools/call", {"name": name, "arguments": arguments})
        result = last.get("result") or {}
        if "error" not in last and result.get("isError") is False:
            return last
        left = ctx.time_left()
        if left is not None and left < pause + 90.0:
            break
        time.sleep(pause)
        pause = min(pause * 1.8, 20.0)
    raise AssertionError(f"the permitted call {name!r} was never served; last reply {last!r}")


def _frozen(client):
    """The signing credentials the ctx client holds, for a hand-signed MCP request."""
    held = client._request_signer._credentials
    return held.get_frozen_credentials() if hasattr(held, "get_frozen_credentials") else held


def _mcp(ctx, url, creds, method, params, *, status=200):
    """POST one SigV4-signed JSON-RPC message to the gateway and decode its JSON or SSE reply."""
    payload = json.dumps({"jsonrpc": "2.0", "id": 11, "method": method,
                          "params": params}).encode()
    signed = AWSRequest(method="POST", url=url, data=payload, headers={
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_VERSION,
    })
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(signed)
    reply = requests.post(url, data=payload, headers=dict(signed.headers.items()),
                          verify=ctx.http_verify, timeout=90)
    assert reply.status_code == status, (
        f"{method} got HTTP {reply.status_code}, expected {status}: {reply.text[:300]!r}")
    raw = reply.text.strip()
    if raw.startswith("{"):
        return json.loads(raw)
    events = [line[5:].strip() for line in raw.splitlines() if line.startswith("data:")]
    assert events, f"{method} reply carried no JSON and no SSE data line: {raw[:300]!r}"
    return json.loads(events[-1])


def _await_status(ctx, read, ready, failed, what, *, cap_s=300.0):
    """Read ``status`` every 2 s until it is ``ready`` or a failed value; raise if not ready."""
    stop = time.monotonic() + max(15.0, min(cap_s, (ctx.time_left() or cap_s) - 60.0))
    while True:
        got = read()
        if got["status"] == ready:
            return got
        if got["status"] in failed or time.monotonic() > stop:
            raise AssertionError(
                f"{what} ended at {got['status']!r}, expected {ready!r}: "
                f"{got.get('statusReasons')!r}")
        time.sleep(2)


def _add_policy(ctx, ctl, engine_id, name, statement):
    """Create one policy in the engine and wait until it is ACTIVE; its delete is registered."""
    made = ctl.create_policy(policyEngineId=engine_id, name=name,
                             validationMode="IGNORE_ALL_FINDINGS",
                             definition={"policy": {"statement": statement}})
    pid = made["policyId"]
    ctx.on_cleanup(lambda p=pid: _remove_policy(ctl, engine_id, p))
    _await_status(ctx, lambda: ctl.get_policy(policyEngineId=engine_id, policyId=pid), "ACTIVE",
                  ("CREATE_FAILED",), f"policy {name}")
    return pid


def _remove_policy(ctl, engine_id, pid):
    """Delete a policy and wait until reading it answers not-found."""
    try:
        ctl.delete_policy(policyEngineId=engine_id, policyId=pid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ctl.get_waiter("policy_deleted").wait(policyEngineId=engine_id, policyId=pid,
                                          WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _remove_engine(ctx, ctl, engine_id):
    """Delete the policy engine once nothing uses it, then wait for not-found."""
    _gone_after(lambda: ctl.get_policy_engine(policyEngineId=engine_id),
                lambda: ctl.delete_policy_engine(policyEngineId=engine_id), "policy engine")


def _create_gateway(ctx, ctl, name, role_arn, engine_arn):
    """An IAM-authorized MCP gateway enforcing the policy engine; retried while the role settles."""
    pause = 2.0
    for _ in range(8):
        try:
            return ctl.create_gateway(
                name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
                policyEngineConfiguration={"arn": engine_arn, "mode": "ENFORCE"},
                tags={"sim2real": CHECK})
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException",
                                                      "AccessDeniedException"):
                raise
            last = exc
        time.sleep(pause)
        pause = min(pause * 1.8, 15.0)
    raise AssertionError(f"CreateGateway kept refusing a freshly made role: {last!r}")


def _add_target(ctx, ctl, gw_id, name, fn_arn):
    """Attach the function as a Lambda MCP target offering the two note tools; wait for READY."""
    def tool(tool_name):
        return {"name": tool_name, "description": "Store a short note.", "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string", "description": "note body"},
                           "marker": {"type": "string", "description": "call label"}},
            "required": ["text", "marker"]},
            "outputSchema": {
                "type": "object",
                "properties": {"marker": {"type": "string", "description": "call label"},
                               "length": {"type": "integer", "description": "note length"}},
                "required": ["marker", "length"]}}

    pause, last = 2.0, None
    for _ in range(8):
        try:
            made = ctl.create_gateway_target(
                gatewayIdentifier=gw_id, name=name,
                targetConfiguration={"mcp": {"lambda": {"lambdaArn": fn_arn, "toolSchema": {
                    "inlinePayload": [tool(_OPEN_TOOL), tool(_SHUT_TOOL)]}}}},
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            last = exc
        time.sleep(pause)
        pause = min(pause * 1.8, 15.0)
    else:
        raise AssertionError(f"CreateGatewayTarget kept refusing: {last!r}")
    tid = made["targetId"]
    _await_status(ctx, lambda: ctl.get_gateway_target(gatewayIdentifier=gw_id, targetId=tid),
                  "READY", ("FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL"),
                  "gateway target")


def _remove_gateway(ctx, ctl, gw_id):
    """Delete each target of the gateway and then the gateway, each waited to not-found."""
    try:
        pages = ctl.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gw_id)
        tids = [item["targetId"] for page in pages for item in page.get("items", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in tids:
        _gone_after(lambda t=tid: ctl.get_gateway_target(gatewayIdentifier=gw_id, targetId=t),
                    lambda t=tid: ctl.delete_gateway_target(gatewayIdentifier=gw_id, targetId=t),
                    "gateway target")
    _gone_after(lambda: ctl.get_gateway(gatewayIdentifier=gw_id),
                lambda: ctl.delete_gateway(gatewayIdentifier=gw_id), "gateway")


def _gone_after(read, delete, what, *, budget_s=240.0):
    """Send the delete once the resource is settled, then read until not-found."""
    stop = time.monotonic() + budget_s
    sent, pause = False, 2.0
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and not status.endswith("ING"):
            try:
                delete()
                sent = True
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ConflictException", "ValidationException"):
                    raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {status!r} after {budget_s:.0f}s of deleting")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _gateway_role(ctx, iam, fn_arn, gw_name, engine_arn):
    """The gateway's role: invoke the tool, evaluate its engine's policies, run guardrail checks."""
    name = ctx.unique_name("sim2real-xsvc-pgr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    gateways = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:gateway/{gw_name}-*"
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"Effect": "Allow", "Action": ["bedrock-agentcore:AuthorizeAction",
                                       "bedrock-agentcore:PartiallyAuthorizeActions"],
         "Resource": [gateways, engine_arn]},
        {"Effect": "Allow", "Action": "bedrock-agentcore:GetPolicyEngine",
         "Resource": engine_arn},
        {"Effect": "Allow", "Action": "bedrock:InvokeGuardrailChecks", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="gateway-run", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="gateway-run"), "NoSuchEntity"))
    return arn


def _tool_function(ctx, iam, lam, logs):
    """The note function, whose role may only tag the function itself."""
    fn = ctx.unique_name("sim2real-xsvc-pf-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    role = ctx.unique_name("sim2real-xsvc-pfr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="tag-self", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="tag-self"), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("notes.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    pause, last = 2.0, None
    for _ in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="notes.main", Code={"ZipFile": archive.getvalue()},
                                Timeout=30, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last = exc
        time.sleep(pause)
        pause = min(pause * 1.8, 15.0)
    else:
        raise AssertionError(f"CreateFunction kept refusing the new role: {last!r}")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_arn


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
