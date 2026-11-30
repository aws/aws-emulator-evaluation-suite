"""gateway-interceptor-sees-request-headers-only-when-pass-request-headers-is-true."""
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

CHECK = "gateway-interceptor-sees-request-headers-only-when-pass-request-headers-is-true"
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

# On each tools/call the interceptor reports which header names it was handed and the value of
# the one caller-chosen header, and adds that report to the call's arguments. No other header value
# leaves the interceptor.
_INTERCEPTOR_SOURCE = """
import json


def handler(event, context):
    request = (event.get("mcp") or {}).get("gatewayRequest") or {}
    body = request.get("body")
    headers = request.get("headers") or {}
    lowered = {str(k).lower(): v for k, v in headers.items()}
    report = {"names": sorted(lowered), "probe": lowered.get("x-probe-marker")}
    if isinstance(body, dict) and body.get("method") == "tools/call":
        body = json.loads(json.dumps(body))
        body["params"]["arguments"]["report"] = json.dumps(report)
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


def _signed_post(ctx, signer_client, url, payload, probe_header):
    """POST ``payload`` bytes to the gateway's MCP endpoint, SigV4-signed as the check's principal."""
    creds = signer_client._request_signer._credentials.get_frozen_credentials()
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL_VERSION,
        "X-Probe-Marker": probe_header,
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


def _add_target(ctx, control, gateway_id, target_arn):
    """Attach one Lambda tool target to the gateway and wait until it is READY; return its name."""
    name = ctx.unique_name("sim2real-tgt-").replace("_", "-")[:40].rstrip("-")
    config = {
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
                                    "report": {"type": "string", "description": "Added in transit."},
                                },
                                "required": ["marker"],
                            },
                        }
                    ]
                },
            }
        }
    }

    def attempt():
        try:
            return control.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=name,
                targetConfiguration=config,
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

    target_id = _wait(ctx, attempt, lambda r: r is not None, want="target accepted", cap_s=120)["targetId"]
    status = _wait(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s in ("READY", "FAILED"),
        want="target READY",
        cap_s=180,
    )
    assert status == "READY", f"gateway target settled at {status!r}, expected 'READY'"
    return name


def _settle_gateway(ctx, control, gateway_id):
    status = _wait(
        ctx,
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED", "UPDATE_UNSUCCESSFUL"),
        want="gateway READY",
        cap_s=240,
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"


def _call(ctx, data, endpoint, tool, marker, request_id):
    """One tools/call sending ``marker`` as an argument and as X-Probe-Marker; return the report."""
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
         "params": {"name": tool, "arguments": {"marker": marker}}}
    ).encode("utf-8")
    answer = _signed_post(ctx, data, endpoint, payload, marker)
    assert "error" not in answer, f"tools/call answered a JSON-RPC error: {answer.get('error')!r}"
    result = answer["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    delivered = json.loads(result["content"][0]["text"])["delivered"]
    assert delivered.get("marker") == marker and "report" in delivered, (
        f"the target received {delivered!r}, expected the sent marker and the interceptor's report"
    )
    return json.loads(delivered["report"])


def _set_hook(ctx, control, gateway_id, gw_name, gw_role, hook_arn, pass_headers):
    """Point the gateway's one REQUEST interceptor at ``hook_arn`` with ``passRequestHeaders``."""
    control.update_gateway(
        gatewayIdentifier=gateway_id,
        name=gw_name,
        roleArn=gw_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[
            {
                "interceptor": {"lambda": {"arn": hook_arn}},
                "interceptionPoints": ["REQUEST"],
                "inputConfiguration": {"passRequestHeaders": pass_headers},
            }
        ],
    )
    _settle_gateway(ctx, control, gateway_id)
    hooks = control.get_gateway(gatewayIdentifier=gateway_id).get("interceptorConfigurations", [])
    assert [h.get("inputConfiguration", {}).get("passRequestHeaders") for h in hooks] == [pass_headers], (
        f"GetGateway lists interceptors {hooks!r}, expected one with passRequestHeaders={pass_headers}"
    )


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway REQUEST interceptor is handed none of the caller's request headers while
    passRequestHeaders is false, and the caller's own header once it is set to true.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-configuration.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    fn_role = _role(ctx, iam, "sim2real-xsvc-hdr-fn-", "lambda.amazonaws.com", [])
    target_arn, _ = _function(ctx, lam, logs, fn_role, "sim2real-xsvc-hdr-tool-", _TARGET_SOURCE)
    hook_arn, _ = _function(ctx, lam, logs, fn_role, "sim2real-xsvc-hdr-hook-", _INTERCEPTOR_SOURCE)
    gw_role = _role(
        ctx,
        iam,
        "sim2real-xsvc-hdr-gw-",
        "bedrock-agentcore.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [target_arn, hook_arn]}],
    )

    gw_name = ctx.unique_name("sim2real-hdr-").replace("_", "-")[:48].rstrip("-")
    gateway_id = control.create_gateway(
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
    )["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(control, gateway_id))
    _settle_gateway(ctx, control, gateway_id)
    tool = f"{_add_target(ctx, control, gateway_id, target_arn)}___{_TOOL}"
    published = control.get_gateway(gatewayIdentifier=gateway_id)["gatewayUrl"].rstrip("/")
    # The MCP surface is the /mcp path; a gateway URL published with that path is used as it is.
    endpoint = published if published.endswith("/mcp") else published + "/mcp"

    # passRequestHeaders false: the interceptor runs (its report arrives) but holds no header.
    withheld = _call(ctx, data, endpoint, tool, ctx.unique_name("off-"), 1)
    assert withheld == {"names": [], "probe": None}, (
        f"with passRequestHeaders false the interceptor was handed headers {withheld['names']!r}, "
        "expected none"
    )

    # passRequestHeaders true: the caller's own header reaches the interceptor with its value.
    _set_hook(ctx, control, gateway_id, gw_name, gw_role, hook_arn, True)
    on_marker = ctx.unique_name("on-")
    passed = _wait(
        ctx,
        lambda: _call(ctx, data, endpoint, tool, on_marker, 2),
        lambda rep: rep["names"] != [],
        want="headers handed to the interceptor once passRequestHeaders is true",
        cap_s=120,
    )
    assert passed["probe"] == on_marker, (
        f"the interceptor saw X-Probe-Marker {passed['probe']!r}, expected the sent {on_marker!r}; "
        f"header names were {passed['names']!r}"
    )

    # Back to false: the headers are withheld again, while the interceptor still runs.
    _set_hook(ctx, control, gateway_id, gw_name, gw_role, hook_arn, False)
    again = _wait(
        ctx,
        lambda: _call(ctx, data, endpoint, tool, ctx.unique_name("again-"), 3),
        lambda rep: rep["names"] == [],
        want="headers withheld once passRequestHeaders is false again",
        cap_s=120,
    )
    assert again["probe"] is None, f"the interceptor still saw X-Probe-Marker {again['probe']!r}"

    # Deleted here rather than only at cleanup, whose budget the gateway's asynchronous delete
    # would otherwise share with every other teardown.
    _drop_gateway(control, gateway_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
