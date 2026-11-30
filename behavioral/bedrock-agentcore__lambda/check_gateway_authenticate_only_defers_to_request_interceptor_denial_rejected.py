"""gateway-authenticate-only-defers-to-request-interceptor-denial-rejected."""
from __future__ import annotations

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

CHECK = "gateway-authenticate-only-defers-to-request-interceptor-denial-rejected"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_MCP_VERSION = "2025-03-26"
_TOOL = "stampCall"

# The tool tags its own function with the call's marker, a side effect readable through Lambda.
_TOOL_SOURCE = """
import boto3

_LAMBDA = boto3.client("lambda")


def handler(event, context):
    marker = str(event.get("marker", ""))
    _LAMBDA.tag_resource(Resource=context.invoked_function_arn, Tags={"call-" + marker: "seen"})
    return {"stamped": marker}
"""

# The interceptor is the only authorization: a tools/call without the expected ticket is answered
# by the interceptor itself and never reaches the target.
_INTERCEPTOR_SOURCE = """
import os


def handler(event, context):
    request = (event.get("mcp") or {}).get("gatewayRequest") or {}
    body = request.get("body") or {}
    args = (body.get("params") or {}).get("arguments") or {}
    if body.get("method") != "tools/call" or args.get("ticket") == os.environ["TICKET"]:
        return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
    refusal = {
        "jsonrpc": "2.0",
        "id": body.get("id"),
        "error": {"code": -32003, "message": "ticket refused for marker " + str(args.get("marker"))},
    }
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {"transformedGatewayResponse": {"statusCode": 403, "body": refusal}},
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


def _function(ctx, lam, logs, name: str, role_arn: str, source: str,
              env: dict | None = None) -> str:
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
                Environment={"Variables": env or {}},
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


def _unsigned_post(ctx, url: str, message: dict) -> tuple[int, str]:
    target, extra = ctx.endpoint_route(url)
    resp = urllib3.PoolManager().request(
        "POST", target, body=json.dumps(message).encode(),
        headers={"content-type": "application/json",
                 "accept": "application/json, text/event-stream",
                 "MCP-Protocol-Version": _MCP_VERSION, **extra},
        retries=False, timeout=60.0,
    )
    return resp.status, resp.data.decode("utf-8", "replace")


def _marks(lam, fn_arn: str) -> set[str]:
    """The call markers the tool has stamped on its own function."""
    tags_now = lam.list_tags(Resource=fn_arn)["Tags"]
    return {k[len("call-"):] for k in tags_now if k.startswith("call-")}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AUTHENTICATE_ONLY gateway still refuses an unsigned call but makes no authorization
    decision: its REQUEST interceptor's refusal is what the signed caller gets, and the target
    never runs until the interceptor admits the same call.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    tool_fn = ctx.unique_name("sim2real-xsvc-aonly-tool-")
    tool_arn_form = f"arn:aws:lambda:{ctx.region}:{account}:function:{tool_fn}"
    fn_role = ctx.unique_name("sim2real-xsvc-aonly-fn-")
    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=fn_role, PolicyName="stamp-self",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": tool_arn_form},
        ]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=fn_role, PolicyName="stamp-self"),
        "NoSuchEntity",
    ))

    ticket = "t" + uuid.uuid4().hex[:12]
    tool_arn = _function(ctx, lam, logs, tool_fn, fn_role_arn, _TOOL_SOURCE)
    hook_fn = ctx.unique_name("sim2real-xsvc-aonly-hook-")
    hook_arn = _function(ctx, lam, logs, hook_fn, fn_role_arn, _INTERCEPTOR_SOURCE,
                         env={"TICKET": ticket})

    gw_role = ctx.unique_name("sim2real-xsvc-aonly-gw-")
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
        name=ctx.unique_name("sim2real-xsvc-aonly-"),
        roleArn=gw_role_arn,
        protocolType="MCP",
        authorizerType="AUTHENTICATE_ONLY",
        interceptorConfigurations=[{
            "interceptor": {"lambda": {"arn": hook_arn}},
            "interceptionPoints": ["REQUEST"],
            "inputConfiguration": {"passRequestHeaders": False},
        }],
        tags={"sim2real": CHECK},
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _gateway_gone(ctl, gateway_id))
    gw = _until(ctx, lambda: ctl.get_gateway(gatewayIdentifier=gateway_id),
                lambda g: g["status"] in ("READY", "FAILED"), "gateway settled")
    assert gw["status"] == "READY", f"gateway settled at {gw['status']!r}: {gw.get('statusReasons')!r}"
    assert gw["authorizerType"] == "AUTHENTICATE_ONLY", (
        f"GetGateway reports authorizerType {gw['authorizerType']!r}"
    )

    target_name = ctx.unique_name("sim2real-aonly-")
    schema = {"inlinePayload": [{
        "name": _TOOL,
        "description": "Record that a call with the given marker ran.",
        "inputSchema": {"type": "object",
                        "properties": {"marker": {"type": "string"},
                                       "ticket": {"type": "string"}},
                        "required": ["marker"]},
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
    tool = f"{target_name}___{_TOOL}"

    def call(marker: str, presented: str, call_id: int):
        return _signed_post(ctx, url, creds, ctx.region, {
            "jsonrpc": "2.0", "id": call_id, "method": "tools/call",
            "params": {"name": tool, "arguments": {"marker": marker, "ticket": presented}},
        })

    # Positive control: the admitted call reaches the tool, which stamps its function.
    first = "a" + uuid.uuid4().hex[:10]
    started = time.monotonic()
    # The gateway role's grant may still be propagating to the interceptor and tool invokes.
    ok = _until(ctx, lambda: call(first, ticket, 1),
                lambda r: r[0] == 200 and '"error"' not in r[1],
                "an admitted tools/call answered by the tool", cap_s=120.0, pause_s=2.0)
    result = _rpc_body(ok[1])["result"]
    assert result.get("isError") is not True, f"the admitted call reported a tool error: {result!r}"
    _until(ctx, lambda: _marks(lam, tool_arn), lambda m: first in m,
           "the admitted call's stamp on the tool function", cap_s=60.0, pause_s=1.0)
    latency = time.monotonic() - started

    # The one broken thing: a wrong ticket on an otherwise identical signed call.
    second = "b" + uuid.uuid4().hex[:10]
    status, text = call(second, "x" + ticket, 2)
    assert status == 403, f"the refused call returned HTTP {status}: {text[:300]!r}"
    refusal = _rpc_body(text)
    assert refusal == {
        "jsonrpc": "2.0", "id": 2,
        "error": {"code": -32003, "message": f"ticket refused for marker {second}"},
    }, f"the refused call's body was {refusal!r}, not the interceptor's refusal"

    # Authentication is still the gateway's: the admitted call, unsigned, is refused at the door.
    third = "c" + uuid.uuid4().hex[:10]
    bare_status, bare_text = _unsigned_post(ctx, url, {
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": tool, "arguments": {"marker": third, "ticket": ticket}},
    })
    assert bare_status == 401, (
        f"an unsigned call to the AUTHENTICATE_ONLY gateway returned HTTP {bare_status}: "
        f"{bare_text[:300]!r}"
    )
    bare = _rpc_body(bare_text)
    assert bare == {
        "jsonrpc": "2.0", "id": 3,
        "error": {"code": -32001, "message": "Authentication error - Invalid credentials"},
    }, f"the unsigned call's body was {bare!r}"

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    leaked: set[str] = set()
    while time.monotonic() < deadline:
        leaked |= _marks(lam, tool_arn) & {second, third}
        time.sleep(1)
    assert not leaked, f"the tool ran for refused calls {sorted(leaked)!r}"

    # Restore: the refused marker with the right ticket now reaches the tool.
    again = call(second, ticket, 4)
    assert again[0] == 200, f"the corrected call returned HTTP {again[0]}: {again[1][:300]!r}"
    assert _rpc_body(again[1])["result"].get("isError") is not True, (
        f"the corrected call reported a tool error: {again[1][:300]!r}"
    )
    marks = _until(ctx, lambda: _marks(lam, tool_arn), lambda m: second in m,
                   "the corrected call's stamp on the tool function", cap_s=60.0, pause_s=1.0)
    assert third not in marks, f"the unsigned call's marker appeared on the tool: {sorted(marks)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
