"""gateway-openapi-target-signs-function-url-as-gateway-role."""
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

CHECK = "gateway-openapi-target-signs-function-url-as-gateway-role"
GROUP = "gateway-outbound-auth"
SERVICES = ["bedrock-agentcore", "lambda"]

_MCP_VERSION = "2025-03-26"
_OPERATION = "echoCaller"
# Identifier grammars from the service model.
_GATEWAY_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")
_TARGET_ID = re.compile(r"[0-9a-zA-Z]{10}")
# The function answers with the IAM identity its URL authenticated, which only a request the
# gateway signed with its own role credentials can carry.
_ECHO = '''
import json


def echo(event, context):
    iam = ((event.get("requestContext") or {}).get("authorizer") or {}).get("iam") or {}
    raw = event.get("body") or "{}"
    sent = json.loads(raw)
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(
            {"note": sent.get("note"), "caller": iam.get("userArn"), "path": event.get("rawPath")}
        ),
    }
'''


def _wait_budget(ctx, cap: float, reserve: float = 90.0, floor: float = 20.0) -> float:
    left = ctx.time_left()
    room = cap if left is None else min(cap, left - reserve)
    return max(floor, room)


def _gone(undo, *codes: str):
    """A cleanup where only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _clear_function_logs(logs, name: str, budget_s: float) -> None:
    """Remove the function's log group until three reads in a row no longer find it."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name!r} kept returning for {budget_s:.0f}s")
            time.sleep(2)


def _role(ctx, iam, principal: str, policy: dict | None, condition: dict | None = None) -> tuple:
    name = ctx.unique_name("sim2real-xsvc-gwfn-")
    statement = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if condition:
        statement["Condition"] = condition
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _gone(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"
            )
        )
    return name, arn


def _echo_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("echo.py", _ECHO)
    return buf.getvalue()


def _echo_function(ctx, iam, lam, logs) -> tuple[str, str, str]:
    """An echo function behind an AWS_IAM function URL: (name, function ARN, URL)."""
    _, role_arn = _role(ctx, iam, "lambda.amazonaws.com", None)
    name = ctx.unique_name("sim2real-xsvc-gwfn-")
    ctx.on_cleanup(lambda: _clear_function_logs(logs, f"/aws/lambda/{name}", 120.0))
    stop = time.monotonic() + _wait_budget(ctx, 90.0)
    delay = 1.0
    while True:
        try:
            made = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="echo.echo",
                Code={"ZipFile": _echo_zip()},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new execution role is refused until IAM has propagated it.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"the echo function's role never became assumable: {err!r}")
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(
        _gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    url = lam.create_function_url_config(FunctionName=name, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(
        _gone(
            lambda: lam.delete_function_url_config(FunctionName=name), "ResourceNotFoundException"
        )
    )
    return name, made["FunctionArn"], url


_UNSETTLED = ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING")


def _settle(read, what: str, budget_s: float) -> str:
    stop = time.monotonic() + budget_s
    status = read()
    while status in _UNSETTLED:
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)
        status = read()
    return status


def _delete_settled(read, delete, what: str, budget_s: float) -> None:
    """Delete once the resource leaves a transitional status, then wait for not-found."""
    stop = time.monotonic() + budget_s
    asked = False
    while True:
        try:
            status = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in _UNSETTLED:
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        if time.monotonic() > stop:
            raise AssertionError(f"teardown: {what} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _schema(url: str) -> str:
    return json.dumps(
        {
            "openapi": "3.0.1",
            "info": {"title": "caller echo", "version": "1.0.0"},
            "servers": [{"url": url.rstrip("/")}],
            "paths": {
                "/echo": {
                    "post": {
                        "operationId": _OPERATION,
                        "description": "Echo a note and the authenticated caller.",
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"note": {"type": "string"}},
                                        "required": ["note"],
                                    }
                                }
                            },
                        },
                        "responses": {
                            "200": {
                                "description": "The echoed note and caller.",
                                "content": {"application/json": {"schema": {"type": "object"}}},
                            }
                        },
                    }
                }
            },
        }
    )


def _signer_credentials(client):
    raw = client._request_signer._credentials
    return raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw


def _rpc(ctx, endpoint: str, creds, method: str, params: dict) -> dict:
    """One SigV4-signed MCP JSON-RPC request to the gateway endpoint."""
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).encode()
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_VERSION,
    }
    req = AWSRequest(method="POST", url=endpoint, data=body, headers=dict(headers))
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    url, route = ctx.endpoint_route(endpoint)
    resp = urllib3.PoolManager().request(
        "POST", url, body=body, headers={**dict(req.headers.items()), **route}, retries=False
    )
    text = resp.data.decode("utf-8", "replace")
    assert resp.status == 200, f"MCP {method} answered HTTP {resp.status}: {text[:300]!r}"
    raw = text.strip()
    if not raw.startswith("{"):
        frames = [ln[5:].strip() for ln in raw.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} body is neither JSON nor SSE: {text[:300]!r}"
        raw = frames[-1]
    answer = json.loads(raw)
    assert "error" not in answer, f"MCP {method} returned a JSON-RPC error: {answer['error']!r}"
    return answer["result"]


_ROLE_NOT_READY = "InternalServerException - Failed to obtain execution role credentials"


def _call_once_role_usable(ctx, endpoint: str, creds, tool: str, arguments: dict) -> dict:
    """tools/call, repeated only while the gateway cannot yet assume its newly created role."""
    stop = time.monotonic() + _wait_budget(ctx, 120.0)
    for attempt in range(8):
        result = _rpc(ctx, endpoint, creds, "tools/call", {"name": tool, "arguments": arguments})
        texts = [c.get("text") for c in result.get("content", [])]
        if not (result.get("isError") and texts == [_ROLE_NOT_READY]):
            return result
        if time.monotonic() > stop:
            break
        time.sleep(min(2.0 * 2**attempt, 15.0))
    return result


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An OpenAPI gateway target with iamCredentialProvider service 'lambda' reaches an AWS_IAM
    function URL signed as the gateway's own role, and the tool result carries the function's answer.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-building-adding-targets-authorization.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    fn_name, fn_arn, fn_url = _echo_function(ctx, iam, lam, logs)
    gw_role_name, gw_role_arn = _role(
        ctx,
        iam,
        "bedrock-agentcore.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["lambda:InvokeFunctionUrl", "lambda:InvokeFunction"],
                    "Resource": fn_arn,
                }
            ],
        },
        {"StringEquals": {"aws:SourceAccount": ctx.account}},
    )

    gateway = ctl.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-gw-"),
        roleArn=gw_role_arn,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gw_id = gateway["gatewayId"]
    ctx.on_cleanup(
        lambda: _delete_settled(
            lambda: ctl.get_gateway(gatewayIdentifier=gw_id)["status"],
            lambda: ctl.delete_gateway(gatewayIdentifier=gw_id),
            "gateway",
            300.0,
        )
    )
    assert _GATEWAY_ID.fullmatch(gw_id), (
        f"CreateGateway returned a gatewayId of {len(gw_id)} characters outside its grammar"
    )
    status = _settle(
        lambda: ctl.get_gateway(gatewayIdentifier=gw_id)["status"], "gateway", _wait_budget(ctx, 180.0)
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"

    target_name = "fnurl" + ctx.unique_name("")[:10]
    stop = time.monotonic() + _wait_budget(ctx, 120.0)
    delay = 2.0
    while True:
        try:
            target = ctl.create_gateway_target(
                gatewayIdentifier=gw_id,
                name=target_name,
                targetConfiguration={"mcp": {"openApiSchema": {"inlinePayload": _schema(fn_url)}}},
                credentialProviderConfigurations=[
                    {
                        "credentialProviderType": "GATEWAY_IAM_ROLE",
                        "credentialProvider": {"iamCredentialProvider": {"service": "lambda"}},
                    }
                ],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The gateway re-validates that it can assume its fresh role; wait out propagation.
            if err["Code"] != "ValidationException" or "AssumeRole" not in err["Message"]:
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"the gateway role never became assumable: {err!r}")
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    target_id = target["targetId"]
    ctx.on_cleanup(
        lambda: _delete_settled(
            lambda: ctl.get_gateway_target(gatewayIdentifier=gw_id, targetId=target_id)["status"],
            lambda: ctl.delete_gateway_target(gatewayIdentifier=gw_id, targetId=target_id),
            "gateway target",
            300.0,
        )
    )
    assert _TARGET_ID.fullmatch(target_id), (
        f"CreateGatewayTarget returned a targetId of {len(target_id)} characters outside its grammar"
    )
    t_status = _settle(
        lambda: ctl.get_gateway_target(gatewayIdentifier=gw_id, targetId=target_id)["status"],
        "gateway target",
        _wait_budget(ctx, 180.0),
    )
    assert t_status == "READY", f"gateway target settled at {t_status!r}, expected 'READY'"

    endpoint = ctl.get_gateway(gatewayIdentifier=gw_id)["gatewayUrl"].rstrip("/")
    if not endpoint.endswith("/mcp"):
        endpoint += "/mcp"
    creds = _signer_credentials(agentcore)
    tool = f"{target_name}___{_OPERATION}"
    listed = _rpc(ctx, endpoint, creds, "tools/list", {})
    names = [t["name"] for t in listed["tools"]]
    assert tool in names, f"tools/list does not advertise {tool!r}: {names!r}"

    note = f"note-{ctx.unique_name('')}"
    result = _call_once_role_usable(ctx, endpoint, creds, tool, {"note": note})
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    texts = [c.get("text", "") for c in result.get("content", []) if c.get("type") == "text"]
    assert len(texts) == 1, f"expected one text content block, got {result.get('content')!r}"
    answer = json.loads(texts[0])
    assert answer["note"] == note, f"the function echoed note {answer['note']!r}, sent {note!r}"
    assert answer["path"] == "/echo", f"the function URL was called at {answer['path']!r}"
    partition = gw_role_arn.split(":")[1]
    prefix = f"arn:{partition}:sts::{ctx.account}:assumed-role/{gw_role_name}/"
    caller = answer["caller"] or ""
    assert caller.startswith(prefix), (
        f"the function URL authenticated caller {caller!r}, expected a session of the gateway "
        f"role ({len(gw_role_name)}-character name) in this account"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
