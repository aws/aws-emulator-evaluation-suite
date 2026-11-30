"""gateway-request-interceptor-receives-versioned-raw-and-parsed-request."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-request-interceptor-receives-versioned-raw-and-parsed-request"
GROUP = "interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_TOOL = "echoArgs"
_PROTOCOL_VERSION = "2025-03-26"

# The tool target hands back exactly the arguments the gateway delivered to it.
_TARGET_SOURCE = """
def handler(event, context):
    return {"delivered": event}
"""

# The interceptor summarises the payload it was handed and, on a tools/call, adds that summary to
# the call's arguments, so the caller reads it back in the tool result.
_INTERCEPTOR_SOURCE = """
import hashlib
import json


def handler(event, context):
    mcp = event.get("mcp") or {}
    raw = (mcp.get("rawGatewayRequest") or {}).get("body")
    parsed = mcp.get("gatewayRequest") or {}
    body = parsed.get("body")
    summary = {
        "topKeys": sorted(event),
        "inputVersion": event.get("interceptorInputVersion"),
        "mcpKeys": sorted(k for k, v in mcp.items() if v is not None),
        "responseSoFar": repr(mcp.get("gatewayResponse"))[:200],
        "rawType": type(raw).__name__,
        "rawDigest": hashlib.sha256(raw.encode("utf-8")).hexdigest() if isinstance(raw, str) else None,
        "requestKeys": sorted(parsed),
        "path": parsed.get("path"),
        "httpMethod": parsed.get("httpMethod"),
        "bodyType": type(body).__name__,
        "bodyMethod": body.get("method") if isinstance(body, dict) else None,
        "bodyId": body.get("id") if isinstance(body, dict) else None,
        "bodyParams": body.get("params") if isinstance(body, dict) else None,
    }
    if isinstance(body, dict) and body.get("method") == "tools/call":
        body = json.loads(json.dumps(body))
        body["params"]["arguments"]["observed"] = json.dumps(summary, sort_keys=True)
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
"""


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=1.0, budget_s=20.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise otherwise."""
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


def _wait(ctx, probe, done, *, want, cap_s):
    """Poll ``probe`` until ``done`` holds, within ``cap_s`` and the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    seen = probe()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{want}: not reached within {budget:.0f}s; last saw {seen!r}")
        time.sleep(2.0)
        seen = probe()
    return seen


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _role(ctx, iam, prefix, service, statements):
    """A role ``service`` may assume, carrying one inline policy of ``statements``."""
    name = ctx.unique_name(prefix)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="inline",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")
        )
    return arn


def _function(ctx, lam, logs, role_arn, prefix, source):
    """A function running ``source``; its log group is reaped after the function is deleted."""
    name = ctx.unique_name(prefix)[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    def create():
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime=_RUNTIME,
                Role=role_arn,
                Handler="main.handler",
                Code={"ZipFile": _zip(source)},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            # A just-created execution role is not assumable at once; only that refusal is retried.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in str(exc):
                return None
            raise

    created = _wait(ctx, create, lambda r: r is not None, want=f"function {name} created", cap_s=90)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    state = _wait(
        ctx,
        lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"),
        want=f"function {name} settled",
        cap_s=90,
    )
    assert state == "Active", f"function {name} settled at {state!r}, expected 'Active'"
    return created["FunctionArn"], name


def _drop_gateway(control, gateway_id):
    """Delete each target of the gateway, then the gateway, waiting until each is gone."""
    try:
        items = control.list_gateway_targets(gatewayIdentifier=gateway_id).get("items", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for item in items:
        _gone(
            lambda tid=item["targetId"]: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
            lambda tid=item["targetId"]: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
        )
    _gone(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
    )


def _gone(read, delete, *, budget_s=45.0):
    """Delete once the resource is out of a transitional status, then wait for ResourceNotFound."""
    deadline = time.monotonic() + budget_s
    sent = False
    while True:
        try:
            status = read()["status"]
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
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: resource still present at status {status!r} after {budget_s}s")
        time.sleep(2.0)


def _signed_post(ctx, signer_client, url, payload):
    """POST ``payload`` bytes to the gateway's MCP endpoint, SigV4-signed as the check's principal."""
    creds = signer_client._request_signer._credentials.get_frozen_credentials()
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL_VERSION,
    }
    req = AWSRequest(method="POST", url=url, data=payload, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    dial, extra = ctx.endpoint_route(url)
    resp = requests.post(
        dial, data=payload, headers={**dict(req.headers.items()), **extra}, timeout=60, verify=ctx.http_verify
    )
    assert resp.status_code == 200, f"MCP POST answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    text = resp.text.strip()
    if text.startswith("{"):
        return json.loads(text)
    frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
    assert frames, f"MCP answer is neither JSON nor an event stream with data frames: {text[:300]!r}"
    return json.loads(frames[-1])


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway REQUEST interceptor receives interceptorInputVersion 1.0, the raw request body as
    sent and a parsed gatewayRequest with path, httpMethod and body, and what it returns is the
    request the Lambda tool target then receives.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    fn_role = _role(ctx, iam, "sim2real-xsvc-icpt-fn-", "lambda.amazonaws.com", [])
    target_arn, _ = _function(ctx, lam, logs, fn_role, "sim2real-xsvc-icpt-tool-", _TARGET_SOURCE)
    hook_arn, _ = _function(ctx, lam, logs, fn_role, "sim2real-xsvc-icpt-hook-", _INTERCEPTOR_SOURCE)
    gw_role = _role(
        ctx,
        iam,
        "sim2real-xsvc-icpt-gw-",
        "bedrock-agentcore.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [target_arn, hook_arn]}],
    )

    gw_name = ctx.unique_name("sim2real-icpt-").replace("_", "-")[:48].rstrip("-")
    created = control.create_gateway(
        name=gw_name,
        roleArn=gw_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[
            {
                "interceptor": {"lambda": {"arn": hook_arn}},
                "interceptionPoints": ["REQUEST"],
                "inputConfiguration": {"passRequestHeaders": False},
            }
        ],
        tags={"sim2real": CHECK},
    )
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(control, gateway_id))
    status = _wait(
        ctx,
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED"),
        want="gateway READY",
        cap_s=240,
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"
    hooks = control.get_gateway(gatewayIdentifier=gateway_id).get("interceptorConfigurations", [])
    assert [h["interceptor"]["lambda"]["arn"] for h in hooks] == [hook_arn], (
        f"GetGateway lists interceptors {hooks!r}, expected exactly the one REQUEST hook"
    )

    tgt_name = ctx.unique_name("sim2real-tgt-").replace("_", "-")[:40].rstrip("-")
    target_config = {
        "mcp": {
            "lambda": {
                "lambdaArn": target_arn,
                "toolSchema": {
                    "inlinePayload": [
                        {
                            "name": _TOOL,
                            "description": "Return the arguments the call delivered.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "marker": {"type": "string", "description": "A caller value."},
                                    "observed": {"type": "string", "description": "Added in transit."},
                                },
                                "required": ["marker"],
                            },
                        }
                    ]
                },
            }
        }
    }

    def add_target():
        try:
            return control.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=tgt_name,
                targetConfiguration=target_config,
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )
        except ClientError as exc:
            # The gateway re-checks its new role and that role's grant, which IAM propagates late;
            # only those two refusals are retried.
            err = exc.response["Error"]
            msg = err.get("Message", "")
            if err["Code"] == "ValidationException" and ("AssumeRole" in msg or "lacks permission" in msg):
                return None
            raise

    target_id = _wait(ctx, add_target, lambda r: r is not None, want="target accepted", cap_s=120)["targetId"]
    t_status = _wait(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s in ("READY", "FAILED"),
        want="target READY",
        cap_s=180,
    )
    assert t_status == "READY", f"gateway target settled at {t_status!r}, expected 'READY'"

    published = control.get_gateway(gatewayIdentifier=gateway_id)["gatewayUrl"].rstrip("/")
    # The MCP surface is the /mcp path; a gateway URL published with that path is used as it is.
    endpoint = published if published.endswith("/mcp") else published + "/mcp"
    marker = ctx.unique_name("m-")
    tool = f"{tgt_name}___{_TOOL}"
    request_id = 41
    params = {"name": tool, "arguments": {"marker": marker}}
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    answer = _signed_post(ctx, data, endpoint, payload)
    assert "error" not in answer, f"tools/call answered a JSON-RPC error: {answer.get('error')!r}"
    result = answer["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    delivered = json.loads(result["content"][0]["text"])["delivered"]

    # The target received the caller's argument and the interceptor's addition, nothing else.
    assert set(delivered) == {"marker", "observed"}, (
        f"the target received arguments {sorted(delivered)!r}, expected marker and the "
        "interceptor-added observed"
    )
    assert delivered["marker"] == marker, (
        f"the target received marker {delivered['marker']!r}, expected the sent {marker!r}"
    )
    seen = json.loads(delivered["observed"])
    assert seen["inputVersion"] == "1.0", f"interceptorInputVersion was {seen['inputVersion']!r}, expected '1.0'"
    assert seen["topKeys"] == ["interceptorInputVersion", "mcp"], (
        f"the interceptor payload's top-level keys were {seen['topKeys']!r}"
    )
    assert seen["mcpKeys"] == ["gatewayRequest", "rawGatewayRequest"], (
        f"the payload's mcp object held non-null {seen['mcpKeys']!r}, expected gatewayRequest and "
        f"rawGatewayRequest, with no gatewayResponse yet; gatewayResponse was {seen['responseSoFar']}"
    )
    assert seen["rawType"] == "str", f"rawGatewayRequest.body was a {seen['rawType']!r}, expected a string"
    assert seen["rawDigest"] == hashlib.sha256(payload).hexdigest(), (
        "rawGatewayRequest.body is not byte-for-byte the request body the caller sent: "
        f"digest {seen['rawDigest']!r} vs {hashlib.sha256(payload).hexdigest()!r}"
    )
    assert {"body", "httpMethod", "path"} <= set(seen["requestKeys"]), (
        f"gatewayRequest held {seen['requestKeys']!r}, expected body, httpMethod and path among them"
    )
    assert (seen["path"], seen["httpMethod"]) == ("/mcp", "POST"), (
        f"gatewayRequest path/httpMethod were {seen['path']!r}/{seen['httpMethod']!r}, expected '/mcp'/'POST'"
    )
    assert seen["bodyType"] == "dict", f"gatewayRequest.body was a {seen['bodyType']!r}, expected a JSON object"
    assert (seen["bodyMethod"], seen["bodyId"]) == ("tools/call", request_id), (
        f"the parsed body carried method/id {seen['bodyMethod']!r}/{seen['bodyId']!r}, "
        f"expected 'tools/call'/{request_id}"
    )
    assert seen["bodyParams"] == params, (
        f"the parsed body's params were {seen['bodyParams']!r}, expected the sent {params!r}"
    )

    # Deleted here rather than only at cleanup, whose budget the gateway's asynchronous delete
    # would otherwise share with every other teardown.
    _drop_gateway(control, gateway_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
