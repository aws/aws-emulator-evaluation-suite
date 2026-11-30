"""gateway-request-interceptor-sees-headers-only-when-passed."""
from __future__ import annotations

import io
import json
import time
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-request-interceptor-sees-headers-only-when-passed"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_MCP_VERSION = "2025-03-26"
_TOOL = "echoObserved"
_MARKER_HEADER = "X-Probe-Marker"

# Request interceptor: on tools/call it writes what it saw of the marker header into the tool's
# arguments, then forwards the request; every other method passes through unchanged.
_INTERCEPTOR_SOURCE = '''
def handler(event, context):
    request = (event.get("mcp") or {}).get("gatewayRequest") or {}
    body = request.get("body") or {}
    if body.get("method") == "tools/call":
        headers = request.get("headers")
        if not headers:
            seen = "no-headers"
        else:
            lowered = {str(k).lower(): v for k, v in headers.items()}
            seen = lowered.get("x-probe-marker") or "absent:" + ",".join(sorted(lowered))
        params = dict(body.get("params") or {})
        arguments = dict(params.get("arguments") or {})
        arguments["observed"] = seen
        params["arguments"] = arguments
        body = dict(body, params=params)
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
'''

_TARGET_SOURCE = '''
def handler(event, context):
    return {"observed": event.get("observed"), "note": event.get("note")}
'''


def _budget(ctx, want: float, floor: float = 15.0) -> float:
    """``want`` seconds, cut to what the runner has left, never below ``floor``."""
    left = ctx.time_left()
    return want if left is None else max(floor, min(want, left - 60.0))


def _wait_for(read, done, *, budget_s: float, pause_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    end = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause_s)
        value = read()
    return value


def _teardown(undo, *gone_codes: str):
    """A cleanup that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} still reappearing after {budget_s:.0f}s")
            time.sleep(2)


def _role(ctx, iam, service: str, prefix: str) -> tuple[str, str]:
    """A role only ``service`` may assume, from this account; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    statement = {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
    if service != "lambda.amazonaws.com":
        statement["Condition"] = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _function(ctx, awslambda, logs, role_arn: str, prefix: str, source: str) -> str:
    """Create an Active function from ``source``; return its ARN."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    fn = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    def create():
        try:
            return awslambda.create_function(
                FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="main.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=20, Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            # A fresh role is not yet assumable by Lambda; only that refusal is waited out.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and (
                "assume" in exc.response["Error"]["Message"]
            ):
                return None
            raise

    created = _wait_for(create, lambda r: r is not None, budget_s=_budget(ctx, 90.0),
                        pause_s=2.0, what=f"CreateFunction {fn} accepting its role")
    ctx.on_cleanup(_teardown(lambda: awslambda.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    state = _wait_for(
        lambda: awslambda.get_function_configuration(FunctionName=fn)["State"],
        lambda s: s in ("Active", "Failed"), budget_s=_budget(ctx, 90.0), pause_s=2.0,
        what=f"function {fn} leaving Pending",
    )
    assert state == "Active", f"function {fn} settled at {state!r}, expected 'Active'"
    return created["FunctionArn"]


def _gone(read, budget_s: float, what: str) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException."""
    end = time.monotonic() + budget_s
    while True:
        try:
            last = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{what} still present after {budget_s:.0f}s: {last!r}")
        time.sleep(2)


def _delete_gateway(ctx, control, gateway_id: str) -> None:
    """Delete every target, then the gateway, waiting for each to disappear."""
    pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
    try:
        target_ids = [t["targetId"] for page in pages for t in page["items"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for target_id in target_ids:
        _teardown(lambda t=target_id: control.delete_gateway_target(
            gatewayIdentifier=gateway_id, targetId=t), "ResourceNotFoundException")()
        _gone(lambda t=target_id: control.get_gateway_target(
            gatewayIdentifier=gateway_id, targetId=t)["status"],
            _budget(ctx, 120.0), f"gateway target {target_id}")
    _teardown(lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
              "ResourceNotFoundException")()
    _gone(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
          _budget(ctx, 180.0), "gateway")


def _interceptors(function_arn: str, pass_headers: bool) -> list:
    return [{
        "interceptor": {"lambda": {"arn": function_arn}},
        "interceptionPoints": ["REQUEST"],
        "inputConfiguration": {"passRequestHeaders": pass_headers},
    }]


def _settled(ctx, control, gateway_id: str) -> None:
    status = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED", "UPDATE_UNSUCCESSFUL"),
        budget_s=_budget(ctx, 240.0), pause_s=2.0, what="gateway settling",
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"


def _tool_call(ctx, client, url: str, tool: str, marker: str, note: str):
    """One SigV4-signed MCP tools/call carrying the marker header; returns the tool's JSON answer."""
    payload = json.dumps({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": tool, "arguments": {"note": note}},
    }).encode()
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_VERSION,
        _MARKER_HEADER: marker,
    }
    request = AWSRequest(method="POST", url=url, data=payload, headers=headers)
    SigV4Auth(_signing_credentials(client), "bedrock-agentcore", ctx.region).add_auth(request)
    target, extra = ctx.endpoint_route(url)
    reply = urllib3.PoolManager().request(
        "POST", target, body=payload, headers={**dict(request.headers.items()), **extra},
        retries=False,
    )
    text = reply.data.decode("utf-8", "replace")
    assert reply.status == 200, f"tools/call answered HTTP {reply.status}: {text[:300]!r}"
    message = _json_rpc(text)
    assert "error" not in message, f"tools/call returned a JSON-RPC error: {message['error']!r}"
    result = message["result"]
    assert result.get("isError") is not True, f"the tool reported an error: {result!r}"
    return json.loads(result["content"][0]["text"])



def _signing_credentials(client):
    """The frozen credentials the ctx client signs with, so raw requests sign as the check does."""
    creds = client._request_signer._credentials
    return creds.get_frozen_credentials() if hasattr(creds, "get_frozen_credentials") else creds


def _json_rpc(text: str) -> dict:
    """A JSON-RPC message from a plain JSON body or the last SSE data frame."""
    text = text.strip()
    if text.startswith("{"):
        return json.loads(text)
    frames = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    assert frames, f"the answer is neither JSON nor SSE data frames: {text[:300]!r}"
    return json.loads(frames[-1])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A gateway request interceptor with passRequestHeaders true receives the caller's request
    headers and its rewrite reaches the Lambda target; set to false, it receives no headers.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-configuration.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    _, fn_role_arn = _role(ctx, iam, "lambda.amazonaws.com", "sim2real-xsvc-hdrfn-")
    interceptor_arn = _function(ctx, awslambda, logs, fn_role_arn, "sim2real-xsvc-hdrint-",
                                _INTERCEPTOR_SOURCE)
    target_arn = _function(ctx, awslambda, logs, fn_role_arn, "sim2real-xsvc-hdrtgt-",
                           _TARGET_SOURCE)

    gw_role, gw_role_arn = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", "sim2real-xsvc-hdrgw-")
    iam.put_role_policy(
        RoleName=gw_role, PolicyName="invoke-own-functions",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "lambda:InvokeFunction",
            "Resource": [interceptor_arn, target_arn],
        }]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=gw_role, PolicyName="invoke-own-functions"), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-hdrgw-")
    gateway = control.create_gateway(
        name=name, roleArn=gw_role_arn, authorizerType="AWS_IAM",
        interceptorConfigurations=_interceptors(interceptor_arn, True),
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _delete_gateway(ctx, control, gateway_id))
    _settled(ctx, control, gateway_id)
    # The MCP JSON-RPC surface sits at /mcp under the published gateway URL.
    url = gateway["gatewayUrl"].rstrip("/") + "/mcp"

    target_name = ctx.unique_name("echo-")
    tool = {
        "name": _TOOL,
        "description": "Return the observed marker and the caller's note.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "note": {"type": "string", "description": "A caller-chosen note."},
                "observed": {"type": "string", "description": "What the interceptor saw."},
            },
            "required": ["note"],
        },
    }
    target_args = {
        "gatewayIdentifier": gateway_id, "name": target_name,
        "targetConfiguration": {"mcp": {"lambda": {
            "lambdaArn": target_arn, "toolSchema": {"inlinePayload": [tool]}}}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }

    def create_target():
        try:
            return control.create_gateway_target(**target_args)
        except ClientError as exc:
            # The gateway re-checks that it can assume its new role; wait only that out.
            if exc.response["Error"]["Code"] == "ValidationException" and (
                "AssumeRole" in exc.response["Error"]["Message"]
            ):
                return None
            raise

    target = _wait_for(create_target, lambda r: r is not None, budget_s=_budget(ctx, 120.0),
                       pause_s=2.0, what="CreateGatewayTarget accepting the gateway role")
    target_status = _wait_for(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id,
                                           targetId=target["targetId"])["status"],
        lambda s: s in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL", "UPDATE_UNSUCCESSFUL"),
        budget_s=_budget(ctx, 180.0), pause_s=2.0, what="gateway target settling",
    )
    assert target_status == "READY", f"gateway target settled at {target_status!r}, expected 'READY'"
    qualified = f"{target_name}___{_TOOL}"

    marker = ctx.unique_name("marker-")
    passed = _tool_call(ctx, agentcore, url, qualified, marker, "with-headers")
    assert passed == {"observed": marker, "note": "with-headers"}, (
        f"with passRequestHeaders true the target got {passed!r}, expected the interceptor to "
        f"have read the caller's {_MARKER_HEADER} header, {marker!r}, and kept the note"
    )

    control.update_gateway(
        gatewayIdentifier=gateway_id, name=name, roleArn=gw_role_arn, authorizerType="AWS_IAM",
        interceptorConfigurations=_interceptors(interceptor_arn, False),
    )
    _settled(ctx, control, gateway_id)
    config = control.get_gateway(gatewayIdentifier=gateway_id)["interceptorConfigurations"]
    assert config[0]["inputConfiguration"]["passRequestHeaders"] is False, (
        f"after the update the gateway reports {config!r}"
    )

    second = ctx.unique_name("marker-")
    withheld = _tool_call(ctx, agentcore, url, qualified, second, "without-headers")
    assert withheld == {"observed": "no-headers", "note": "without-headers"}, (
        f"with passRequestHeaders false the target got {withheld!r}, expected the interceptor "
        "to have received no headers at all"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
