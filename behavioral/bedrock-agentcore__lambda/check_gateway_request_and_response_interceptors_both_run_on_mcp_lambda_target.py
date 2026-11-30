"""gateway-request-and-response-interceptors-both-run-on-mcp-lambda-target."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-request-and-response-interceptors-both-run-on-mcp-lambda-target"
GROUP = "server-side"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_PROTOCOL = "2025-03-26"
_TOOL = "echoArgs"
# CreateGateway's gatewayId and CreateGatewayTarget's targetId patterns from the API model.
_GATEWAY_ID = re.compile(r"^([0-9a-z][-]?){1,100}-[0-9a-z]{10}$")
_TARGET_ID = re.compile(r"^[0-9a-zA-Z]{10}$")

# The tool function returns exactly the arguments the gateway handed it.
_TOOL_SOURCE = """
def handler(event, context):
    return {"received": event}
"""

# One function serves both interception points: a request pass adds a stamp to tools/call
# arguments; a response pass records, in the result's _meta, whether the target's output it was
# handed already carried that stamp.
_INTERCEPTOR_SOURCE = """
import json
import os

STAMP = os.environ["STAMP"]


def handler(event, context):
    mcp = event["mcp"]
    body = mcp["gatewayRequest"]["body"]
    # The request pass carries gatewayResponse as null.
    if mcp.get("gatewayResponse") is None:
        if body.get("method") == "tools/call":
            body.setdefault("params", {}).setdefault("arguments", {})["stamp"] = STAMP
        return {"interceptorOutputVersion": "1.0",
                "mcp": {"transformedGatewayRequest": {"body": body}}}
    response = mcp["gatewayResponse"]
    out = response.get("body") or {}
    result = out.get("result")
    if isinstance(result, dict):
        result["_meta"] = {
            "responseStamp": STAMP,
            "method": body.get("method"),
            "targetOutputCarriedStamp": STAMP in json.dumps(result.get("content", [])),
        }
    return {"interceptorOutputVersion": "1.0",
            "mcp": {"transformedGatewayResponse": {
                "statusCode": response.get("statusCode", 200), "body": out}}}
"""


def _left(ctx, cap):
    """A wait bound: ``cap`` seconds, or less when the check's budget is nearly spent."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap
    return max(5.0, min(cap, remaining - 60.0))


def _wait_for(ctx, read, done, *, cap, what, pause=2.0):
    """Read until ``done(value)``; raise naming the last value when the bound runs out."""
    deadline = time.monotonic() + _left(ctx, cap)
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(pause)
        value = read()
    return value


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _role(ctx, iam, service, statements, label):
    """A role trusted by ``service`` carrying one inline policy of ``statements``."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
            "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn, source, label, env=None):
    """A Python function from ``source``, Active before it is returned."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    params = {"FunctionName": name, "Runtime": _RUNTIME, "Role": role_arn,
              "Handler": "index.handler", "Code": {"ZipFile": buf.getvalue()},
              "Timeout": 30, "Tags": {"sim2real": CHECK}}
    if env:
        params["Environment"] = {"Variables": env}
    deadline = time.monotonic() + _left(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = lam.create_function(**params)["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago may not be assumable by Lambda yet.
            if (err["Code"] != "InvalidParameterValueException"
                    or "assume" not in err.get("Message", "").lower()
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    state = _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
                      lambda s: s in ("Active", "Failed"), cap=90.0, what=f"function {name}")
    assert state == "Active", f"function {name} settled at {state!r}, expected 'Active'"
    return arn


def _delete_and_wait(ctx, read_status, delete, what):
    """Delete once the resource is out of a transitional status, then wait until it is gone."""
    deadline = time.monotonic() + 300.0
    while True:
        try:
            status = read_status()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ConflictException", "ValidationException"):
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present (status {status!r}) after 300s")
        time.sleep(2)


def _gateway_target(ctx, control, gateway_id, kwargs):
    """CreateGatewayTarget, retried only while the fresh gateway role is not yet assumable."""
    deadline = time.monotonic() + _left(ctx, 120.0)
    for attempt in range(10):
        try:
            return control.create_gateway_target(**kwargs)["targetId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "ValidationException"
                    or "AssumeRole" not in err.get("Message", "")
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(3 * (attempt + 1), 15))
    raise AssertionError("CreateGatewayTarget kept refusing the gateway role")


def _mcp_call(ctx, url, creds, method, params, rpc_id):
    """One SigV4-signed JSON-RPC POST to the gateway's MCP path; returns the parsed reply."""
    body = json.dumps({"jsonrpc": "2.0", "id": rpc_id, "method": method,
                       "params": params}).encode()
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": _PROTOCOL}
    req = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    dial, extra = ctx.endpoint_route(url)
    resp = urllib3.PoolManager().request("POST", dial, body=body,
                                         headers={**dict(req.headers.items()), **extra},
                                         retries=False, timeout=60.0)
    text = resp.data.decode("utf-8", "replace")
    assert resp.status == 200, f"MCP {method} answered HTTP {resp.status}: {text[:300]!r}"
    text = text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} reply is neither JSON nor SSE: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
)
def run(ctx) -> None:
    """On an MCP gateway with a Lambda target, one Lambda configured for REQUEST and RESPONSE
    runs on tools/list and tools/call: the target receives the request pass's rewrite, and the
    caller receives the response pass's rewrite of the target's output.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    signer_client = ctx.client("bedrock-agentcore")
    stamp = ctx.unique_name("stamp-")

    fn_role = _role(ctx, iam, "lambda.amazonaws.com", [], "fn")
    iam.attach_role_policy(
        RoleName=fn_role.rsplit("/", 1)[1],
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(
        RoleName=fn_role.rsplit("/", 1)[1],
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"),
        "NoSuchEntity"))
    tool_arn = _function(ctx, lam, logs, fn_role, _TOOL_SOURCE, "tool")
    hook_arn = _function(ctx, lam, logs, fn_role, _INTERCEPTOR_SOURCE, "hook", {"STAMP": stamp})

    gw_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com",
                    [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                      "Resource": [tool_arn, hook_arn]}], "gw")

    gw_name = ctx.unique_name("sim2real-xsvc-icpt-").replace("_", "-")[:48].rstrip("-")
    deadline = time.monotonic() + _left(ctx, 90.0)
    for attempt in range(10):
        try:
            gateway = control.create_gateway(
                name=gw_name, roleArn=gw_role, protocolType="MCP", authorizerType="AWS_IAM",
                interceptorConfigurations=[{
                    "interceptor": {"lambda": {"arn": hook_arn}},
                    "interceptionPoints": ["REQUEST", "RESPONSE"],
                    "inputConfiguration": {"passRequestHeaders": False},
                }],
                tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "ValidationException"
                    or "role" not in err.get("Message", "").lower()
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(3 * (attempt + 1), 15))
    gateway_id = gateway["gatewayId"]
    assert _GATEWAY_ID.fullmatch(gateway_id), (
        f"CreateGateway returned a gatewayId of {len(gateway_id)} characters that does not match "
        f"{_GATEWAY_ID.pattern!r}")
    ctx.on_cleanup(lambda: _delete_and_wait(
        ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id), "gateway"))
    status = _wait_for(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                       lambda s: s not in ("CREATING", "UPDATING"), cap=180.0,
                       what="gateway status", pause=2.0)
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"
    configured = control.get_gateway(gatewayIdentifier=gateway_id)["interceptorConfigurations"]
    points = sorted(configured[0]["interceptionPoints"])
    assert points == ["REQUEST", "RESPONSE"], (
        f"GetGateway lists interception points {points!r}, expected ['REQUEST', 'RESPONSE']")

    target_name = ctx.unique_name("tgt-").replace("_", "-")[:40].rstrip("-")
    target_id = _gateway_target(ctx, control, gateway_id, {
        "gatewayIdentifier": gateway_id,
        "name": target_name,
        "targetConfiguration": {"mcp": {"lambda": {
            "lambdaArn": tool_arn,
            "toolSchema": {"inlinePayload": [{
                "name": _TOOL,
                "description": "Return the arguments it was called with.",
                "inputSchema": {"type": "object", "properties": {
                    "text": {"type": "string", "description": "Any text."},
                    "stamp": {"type": "string", "description": "Set by the gateway."},
                }, "required": ["text"]},
            }]},
        }}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    })
    assert _TARGET_ID.fullmatch(target_id), (
        f"CreateGatewayTarget returned a targetId of {len(target_id)} characters that does not "
        f"match {_TARGET_ID.pattern!r}")
    ctx.on_cleanup(lambda: _delete_and_wait(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id,
                                           targetId=target_id)["status"],
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id,
                                              targetId=target_id), "gateway target"))
    t_status = _wait_for(
        ctx, lambda: control.get_gateway_target(gatewayIdentifier=gateway_id,
                                                targetId=target_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"), cap=180.0,
        what="gateway target status")
    assert t_status == "READY", f"gateway target settled at {t_status!r}, expected 'READY'"

    # The MCP path is a raw HTTPS POST that no boto3 operation models, so it is signed with the
    # client's own credentials; Context lists no public credentials helper, so this reads
    # botocore's request signer (a private attribute) for them.
    raw = signer_client._request_signer._credentials
    creds = raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw
    url = control.get_gateway(gatewayIdentifier=gateway_id)["gatewayUrl"].rstrip("/")
    if not url.endswith("/mcp"):
        url += "/mcp"
    tool = f"{target_name}___{_TOOL}"

    listed = _mcp_call(ctx, url, creds, "tools/list", {}, 1)
    assert "result" in listed, f"tools/list returned no result: {listed!r}"
    names = [t["name"] for t in listed["result"]["tools"]]
    assert tool in names, f"tools/list does not advertise {tool!r}: {names!r}"
    list_meta = listed["result"].get("_meta") or {}
    assert list_meta.get("responseStamp") == stamp and list_meta.get("method") == "tools/list", (
        f"tools/list result _meta is {list_meta!r}, expected the response pass's stamp "
        f"{stamp!r} for method 'tools/list'")

    text = ctx.unique_name("hello-")
    called = _mcp_call(ctx, url, creds, "tools/call",
                       {"name": tool, "arguments": {"text": text}}, 2)
    assert "result" in called, f"tools/call returned no result: {called!r}"
    result = called["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    echoed = json.loads(result["content"][0]["text"])["received"]
    assert echoed == {"text": text, "stamp": stamp}, (
        f"the target received {echoed!r}, expected the caller's text plus the request pass's "
        f"stamp {stamp!r}")
    call_meta = result.get("_meta") or {}
    assert call_meta == {"responseStamp": stamp, "method": "tools/call",
                         "targetOutputCarriedStamp": True}, (
        f"tools/call result _meta is {call_meta!r}, expected the response pass to have seen "
        f"the target's output carrying {stamp!r}")

    # The function invoked directly with the same arguments returns them unchanged, so the
    # stamp reached the target only through the gateway's request pass.
    direct = json.loads(lam.invoke(FunctionName=tool_arn,
                                   Payload=json.dumps({"text": text}).encode())["Payload"].read())
    assert direct == {"received": {"text": text}}, (
        f"direct invoke of the tool returned {direct!r}, expected only the caller's text")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
