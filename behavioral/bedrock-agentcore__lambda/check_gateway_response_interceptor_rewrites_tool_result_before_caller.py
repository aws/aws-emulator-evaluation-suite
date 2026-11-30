"""gateway-response-interceptor-rewrites-tool-result-before-caller."""
from __future__ import annotations

import hashlib
import io
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-response-interceptor-rewrites-tool-result-before-caller"
GROUP = "interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_MCP_VERSION = "2025-03-26"
_TOOL = "echoWord"

_TOOL_CODE = """
def handler(event, context):
    return {"echo": event.get("word")}
"""

# The response interceptor replaces every tools/call result with a digest of the text the
# gateway was about to send, and passes every other response through unchanged.
_INTERCEPTOR_CODE = """
import hashlib
import json


def handler(event, context):
    response = (event.get("mcp") or {}).get("gatewayResponse") or {}
    body = response.get("body")
    if isinstance(body, str):
        body = json.loads(body)
    body = body or {}
    content = (body.get("result") or {}).get("content")
    if not content:
        return {
            "interceptorOutputVersion": "1.0",
            "mcp": {"transformedGatewayResponse": {
                "statusCode": response.get("statusCode") or 200, "body": body}},
        }
    original = "".join(part.get("text", "") for part in content)
    summary = {"seen": original, "sha256": hashlib.sha256(original.encode()).hexdigest()}
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {"transformedGatewayResponse": {
            "statusCode": 200,
            "body": {"jsonrpc": "2.0", "id": body.get("id"), "result": {
                "content": [{"type": "text", "text": json.dumps(summary)}],
                "isError": False}},
        }},
    }
"""


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway RESPONSE interceptor runs after the Lambda tool answers and before the caller does:
    the caller reads the interceptor's digest of the tool's own output, never the raw result.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    account = ctx.client("sts").get_caller_identity()["Account"]

    # The gateway role is made first, naming the functions it will invoke, so its grant has
    # propagated by the time the gateway first calls them.
    tool_name = ctx.unique_name("sim2real-xsvc-tool-")
    hook_name = ctx.unique_name("sim2real-xsvc-hook-")
    prefix = f"arn:aws:lambda:{ctx.region}:{account}:function:"
    gateway_role = _make_role(
        ctx, iam, "bedrock-agentcore.amazonaws.com", account,
        {
            "Effect": "Allow",
            "Action": "lambda:InvokeFunction",
            "Resource": [prefix + tool_name, prefix + hook_name],
        },
    )
    exec_role = _make_role(ctx, iam, "lambda.amazonaws.com", None)
    tool_arn = _make_function(ctx, awslambda, logs, exec_role, _TOOL_CODE, tool_name)
    hook_arn = _make_function(ctx, awslambda, logs, exec_role, _INTERCEPTOR_CODE, hook_name)

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-gw-"),
        roleArn=gateway_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[
            {"interceptor": {"lambda": {"arn": hook_arn}}, "interceptionPoints": ["RESPONSE"]}
        ],
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _drop_gateway(ctx, control, gid))
    _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id), "gateway")

    target_name = "echo" + ctx.unique_name("")[:10]
    target_id = _create_target(ctx, control, gateway_id, target_name, tool_arn)
    _settle(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        "gateway target",
    )

    assert gateway.get("gatewayUrl"), f"CreateGateway returned no gatewayUrl: {gateway!r}"
    url = _mcp_url(ctx, gateway["gatewayUrl"])
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    qualified = f"{target_name}___{_TOOL}"

    # A response without tool content passes through untouched: the target's tool is listed.
    listed = _mcp(ctx, url, creds, "tools/list", {})
    names = [t.get("name") for t in (listed.get("result") or {}).get("tools", [])]
    assert qualified in names, f"tools/list through the interceptor lists {names!r}, not {qualified!r}"

    word = ctx.unique_name("w")
    called = _mcp(ctx, url, creds, "tools/call", {"name": qualified, "arguments": {"word": word}})
    result = called.get("result")
    assert isinstance(result, dict), f"tools/call returned no result object: {called!r}"
    content = result.get("content") or []
    assert len(content) == 1 and content[0].get("type") == "text", (
        f"the caller received {content!r}, not the single text part the interceptor wrote"
    )
    summary = json.loads(content[0]["text"])
    assert set(summary) == {"seen", "sha256"}, (
        f"the caller read {summary!r}; the interceptor's rewrite carries exactly seen and sha256"
    )
    seen = summary["seen"]
    assert summary["sha256"] == hashlib.sha256(seen.encode()).hexdigest(), (
        f"the digest {summary['sha256']!r} is not the SHA-256 of the text it names, {seen!r}"
    )
    assert json.loads(seen) == {"echo": word}, (
        f"the interceptor saw {seen!r} as the tool's answer, expected the tool's own output "
        f"echoing {word!r}"
    )
    assert result.get("isError") is False, f"the rewritten result carries isError {result!r}"


def _mcp_url(ctx, gateway_url):
    """The gateway's MCP address, as published, with the /mcp path the MCP surface lives on."""
    parts = urllib.parse.urlsplit(ctx.endpoint_url(gateway_url))
    path = parts.path.rstrip("/")
    if not path.endswith("/mcp"):
        path += "/mcp"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _mcp(ctx, url, creds, method, params):
    """One SigV4-signed JSON-RPC request to the gateway; returns the decoded JSON-RPC message."""
    payload = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).encode()
    request = AWSRequest(
        method="POST",
        url=url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": _MCP_VERSION,
        },
    )
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    raw = urllib.request.Request(url, data=payload, headers=dict(request.headers.items()), method="POST")
    try:
        with urllib.request.urlopen(raw, context=_ssl_context(ctx), timeout=60) as resp:
            status, text = resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        status, text = err.code, err.read().decode("utf-8", "replace")
    assert status == 200, f"MCP {method} answered HTTP {status}: {text[:400]!r}"
    text = text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} answer is neither JSON nor SSE data: {text[:400]!r}"
        text = frames[-1]
    message = json.loads(text)
    assert "error" not in message, f"MCP {method} returned a JSON-RPC error: {message['error']!r}"
    return message


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else min(cap_s, max(20.0, left - 90.0))


def _settle(ctx, read, what):
    """Poll an AgentCore resource until READY; any other terminal status fails with its reasons."""
    deadline = time.monotonic() + _budget(ctx, 300.0)
    while True:
        got = read()
        status = got.get("status")
        if status == "READY":
            return
        assert status in ("CREATING", "UPDATING"), (
            f"{what} settled at {status!r}: {got.get('statusReasons')!r}"
        )
        assert time.monotonic() < deadline, f"{what} still {status!r} at the deadline"
        time.sleep(2)


def _create_target(ctx, control, gateway_id, name, function_arn):
    """Create the Lambda tool target, retrying only while the new gateway role is not assumable."""
    schema = {
        "name": _TOOL,
        "description": "Return the given word.",
        "inputSchema": {
            "type": "object",
            "properties": {"word": {"type": "string", "description": "Word to return."}},
            "required": ["word"],
        },
    }
    deadline = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        try:
            return control.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=name,
                targetConfiguration={
                    "mcp": {"lambda": {"lambdaArn": function_arn, "toolSchema": {"inlinePayload": [schema]}}}
                },
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "AssumeRole" not in err.get("Message", ""):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _make_role(ctx, iam, principal, account, statement=None):
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if account:
        trust["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statement:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="invoke",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        )
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity")
        )
    return arn


def _make_function(ctx, awslambda, logs, role_arn, code, name):
    """Create a function from inline source, retrying only while its new role is not assumable."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", code)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = awslambda.create_function(
                FunctionName=name,
                Runtime=_RUNTIME,
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    awslambda.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _drop_gateway(ctx, control, gateway_id):
    """Delete the gateway's targets, then the gateway, waiting until each is gone."""
    try:
        targets = [
            t["targetId"]
            for page in control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
            for t in page.get("items", [])
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in targets:
        _delete_until_gone(
            lambda tid=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            lambda tid=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
        )
    _delete_until_gone(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
    )


def _delete_until_gone(delete, read, budget_s=240.0):
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ConflictException", "ValidationException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    while True:
        try:
            status = read().get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: still {status!r} after {budget_s}s")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete the log group until several consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
