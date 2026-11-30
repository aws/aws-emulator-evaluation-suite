"""gateway-interceptor-gets-headers-only-when-pass-request-headers."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.parse
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-interceptor-gets-headers-only-when-pass-request-headers"
GROUP = "interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_PROTOCOL = "2025-03-26"
_TOOL = "echoNote"
_RUNTIME = "python3.13"

# The interceptor reports whether its input carried request headers, and the value of one header
# the caller sent, by adding them to the tool arguments the target echoes back.
_INTERCEPTOR = '''
def handler(event, context):
    request = (event.get("mcp") or {}).get("gatewayRequest") or {}
    body = request.get("body") or {}
    if body.get("method") == "tools/call":
        params = dict(body.get("params") or {})
        arguments = dict(params.get("arguments") or {})
        headers = request.get("headers")
        if isinstance(headers, dict):
            arguments["headerNames"] = sorted(key.lower() for key in headers)
            for key, value in headers.items():
                if key.lower() == "mcp-protocol-version":
                    arguments["protocolSeen"] = value
        params["arguments"] = arguments
        body = dict(body, params=params)
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
'''

_TARGET = '''
def handler(event, context):
    return {"echo": event}
'''

_SCHEMA = {
    "name": _TOOL,
    "description": "Return the arguments the tool was called with.",
    "inputSchema": {
        "type": "object",
        "description": "A note plus fields an interceptor may add.",
        "properties": {
            "note": {"type": "string", "description": "Caller text."},
            "protocolSeen": {"type": "string", "description": "A header value the interceptor saw."},
            "headerNames": {"type": "array", "items": {"type": "string"}, "description": "Header names."},
        },
        "required": ["note"],
    },
}


_GATEWAY_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")
_GATEWAY_ARN = re.compile(
    r"arn:aws(|-cn|-us-gov):bedrock-agentcore:[a-z0-9-]{1,20}:[0-9]{12}:gateway/([0-9a-z]-?){1,48}-[a-z0-9]{10}"
)
_TARGET_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _gateway_ids(ctx, gateway, account):
    """Hold CreateGateway's id and ARN to their documented patterns, the ARN naming this gateway."""
    gid, arn = gateway["gatewayId"], gateway["gatewayArn"]
    assert _GATEWAY_ID.fullmatch(gid), f"gatewayId of {len(gid)} characters breaks the documented pattern"
    assert _GATEWAY_ARN.fullmatch(arn), f"gatewayArn of {len(arn)} characters breaks the documented pattern"
    assert arn.endswith(f":bedrock-agentcore:{ctx.region}:{account}:gateway/{gid}"), (
        "gatewayArn does not name the caller's Region, account and the returned gatewayId"
    )


def _target_ids(target, gateway):
    """Hold CreateGatewayTarget's targetId to its pattern and its gatewayArn to the parent gateway."""
    tid = target["targetId"]
    assert _TARGET_ID.fullmatch(tid), f"targetId of {len(tid)} characters breaks the documented pattern"
    assert target["gatewayArn"] == gateway["gatewayArn"], (
        "CreateGatewayTarget returned a gatewayArn other than the gateway it was created on"
    )


def _wait(ctx, probe, done, *, budget_s, pause_s, what):
    """Poll ``probe`` until ``done``; the budget never exceeds what the runner leaves."""
    left = ctx.time_left()
    limit = budget_s if left is None else max(5.0, min(budget_s, left - 20.0))
    deadline = time.monotonic() + limit
    seen = probe()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} after {limit:.0f}s")
        time.sleep(pause_s)
        seen = probe()
    return seen


def _gone(undo, *missing):
    """A teardown that raises on any failure but the resource's own not-found codes."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _role(ctx, iam, principal, statements, account):
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if principal.startswith("bedrock-agentcore"):
        trust["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="inline",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(
            _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")
        )
    return arn


def _function(ctx, lam, name, role_arn, source):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    code = archive.getvalue()

    def attempt():
        try:
            return lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="main.handler",
                Code={"ZipFile": code}, Timeout=15, Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            # A new execution role is refused until IAM propagates it.
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "assume" in err["Message"]:
                return None
            raise

    created = _wait(ctx, attempt, lambda r: r is not None, budget_s=90, pause_s=2,
                    what=f"CreateFunction {name} accepting its new role")
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return created["FunctionArn"]


def _assumable(ctx, what, call):
    """Retry ``call`` only while the gateway role's new trust or inline policy propagates."""

    def attempt():
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            pending = "AssumeRole" in err["Message"] or "lacks permission" in err["Message"]
            if err["Code"] == "ValidationException" and pending:
                return None
            raise

    return _wait(ctx, attempt, lambda r: r is not None, budget_s=120, pause_s=2,
                 what=f"{what} accepting the gateway role")


def _settle(ctx, read, what):
    status = _wait(
        ctx, lambda: read()["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        budget_s=240, pause_s=2, what=what,
    )
    assert status == "READY", f"{what} ended {status!r}: {read().get('statusReasons')!r}"


def _drop_gateway(ctx, control, gateway_id):
    """Delete each target, then the gateway, waiting for every delete to finish."""

    def missing(read):
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    try:
        pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
        target_ids = [t["targetId"] for page in pages for t in page["items"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in target_ids:
        read_target = lambda tid=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid)
        _gone(lambda tid=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
              "ResourceNotFoundException")()
        _wait(ctx, lambda r=read_target: missing(r), bool, budget_s=120, pause_s=2,
              what=f"gateway target {tid} deleted")
    _gone(lambda: control.delete_gateway(gatewayIdentifier=gateway_id), "ResourceNotFoundException")()
    _wait(ctx, lambda: missing(lambda: control.get_gateway(gatewayIdentifier=gateway_id)), bool,
          budget_s=120, pause_s=2, what=f"gateway {gateway_id} deleted")


def _rpc(ctx, url, creds, method, params, rpc_id):
    """POST one SigV4-signed JSON-RPC message to the gateway's MCP path and decode the reply."""
    payload = json.dumps({"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}).encode()
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL,
    }
    request = AWSRequest(method="POST", url=url, data=payload, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    dial, extra = ctx.endpoint_route(url)
    trust = ctx.http_verify
    pool = urllib3.PoolManager(ca_certs=trust) if isinstance(trust, str) else urllib3.PoolManager(
        cert_reqs="CERT_REQUIRED" if trust else "CERT_NONE"
    )
    reply = pool.request(
        "POST", dial, body=payload, headers={**dict(request.headers.items()), **extra}, retries=False
    )
    text = reply.data.decode("utf-8", "replace")
    assert reply.status == 200, f"{method} answered HTTP {reply.status}: {text[:300]!r}"
    text = text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"{method} reply is neither JSON nor server-sent events: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)


def _echo(ctx, url, creds, tool, note):
    """Call the echo tool once and return what the target received."""
    called = _rpc(ctx, url, creds, "tools/call", {"name": tool, "arguments": {"note": note}}, 7)
    assert "error" not in called, f"tools/call returned a JSON-RPC error: {called['error']!r}"
    result = called["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    texts = [c["text"] for c in result.get("content", []) if c.get("type") == "text"]
    assert len(texts) == 1, f"expected one text content item from the target, got {result!r}"
    echo = json.loads(texts[0])["echo"]
    assert echo.get("note") == note, f"the target saw note {echo.get('note')!r}, expected {note!r}"
    return echo


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REQUEST interceptor configured without inputConfiguration gets no request headers; once
    the gateway sets passRequestHeaders true, the same call hands it the headers the caller sent.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-configuration.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_role = _role(ctx, iam, "lambda.amazonaws.com", [], account)
    hook_arn = _function(ctx, lam, ctx.unique_name("sim2real-xsvc-hook-"), fn_role, _INTERCEPTOR)
    tool_arn = _function(ctx, lam, ctx.unique_name("sim2real-xsvc-tool-"), fn_role, _TARGET)
    gw_role = _role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [hook_arn, tool_arn]}],
        account,
    )

    gateway_name = ctx.unique_name("sim2real-xsvc-gw-")
    hook = {"interceptor": {"lambda": {"arn": hook_arn}}, "interceptionPoints": ["REQUEST"]}
    gateway = _assumable(ctx, "CreateGateway", lambda: control.create_gateway(
        name=gateway_name,
        roleArn=gw_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[hook],
        tags={"sim2real": CHECK},
    ))
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ctx, control, gateway_id))
    _gateway_ids(ctx, gateway, account)
    _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id), f"gateway {gateway_id}")
    url = gateway["gatewayUrl"]
    assert not (bad := ctx.published_url_mismatch(url, path=r"(/mcp)?/?")), bad

    target_name = ctx.unique_name("sim2real-xsvc-tgt-")
    target = _assumable(ctx, "CreateGatewayTarget", lambda: control.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=target_name,
        targetConfiguration={"mcp": {"lambda": {"lambdaArn": tool_arn, "toolSchema": {"inlinePayload": [_SCHEMA]}}}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    ))
    _target_ids(target, gateway)
    _settle(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target["targetId"]),
        f"gateway target {target_name}",
    )

    creds = ctx.client("bedrock-agentcore")._request_signer._credentials.get_frozen_credentials()
    # The published gatewayUrl names the MCP path itself; a bare host serves it at /mcp.
    mcp_url = url if urllib.parse.urlsplit(url).path.rstrip("/") else url.rstrip("/") + "/mcp"
    tool = f"{target_name}___{_TOOL}"

    default = _echo(ctx, mcp_url, creds, tool, ctx.unique_name("off-"))
    # An absent headers field and an empty one both mean no header reached the interceptor.
    assert not default.get("headerNames"), (
        f"with passRequestHeaders unset the interceptor input carried headers: {default!r}"
    )
    assert "protocolSeen" not in default, (
        f"with passRequestHeaders unset the interceptor read a request header: {default!r}"
    )

    control.update_gateway(
        gatewayIdentifier=gateway_id,
        name=gateway_name,
        roleArn=gw_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[dict(hook, inputConfiguration={"passRequestHeaders": True})],
    )
    _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id), f"gateway {gateway_id} update")
    stored = control.get_gateway(gatewayIdentifier=gateway_id)["interceptorConfigurations"]
    assert [c.get("inputConfiguration", {}).get("passRequestHeaders") for c in stored] == [True], (
        f"GetGateway shows interceptor configurations {stored!r} after enabling passRequestHeaders"
    )

    # The update may take a moment to reach the data plane; converge on it within the deadline.
    passed = _wait(
        ctx, lambda: _echo(ctx, mcp_url, creds, tool, ctx.unique_name("on-")),
        lambda e: bool(e.get("headerNames")), budget_s=90, pause_s=2,
        what="the interceptor receiving headers after passRequestHeaders was enabled",
    )
    assert "mcp-protocol-version" in passed["headerNames"], (
        f"with passRequestHeaders true the interceptor got headers without MCP-Protocol-Version: {passed!r}"
    )
    assert passed.get("protocolSeen") == _PROTOCOL, (
        f"the interceptor saw MCP-Protocol-Version {passed.get('protocolSeen')!r}, "
        f"expected the {_PROTOCOL!r} the caller sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
