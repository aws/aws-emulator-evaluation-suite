"""gateway-request-interceptor-runs-on-every-tools-call-once-attached."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-request-interceptor-runs-on-every-tools-call-once-attached"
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

# On each tools/call the interceptor stamps the call's arguments with the marker it saw and the id
# of its own invocation, so every intercepted request is visible in the tool result.
_INTERCEPTOR_SOURCE = """
import json


def handler(event, context):
    body = ((event.get("mcp") or {}).get("gatewayRequest") or {}).get("body")
    if isinstance(body, dict) and body.get("method") == "tools/call":
        body = json.loads(json.dumps(body))
        args = body["params"]["arguments"]
        args["stamp"] = json.dumps({"marker": args.get("marker"), "invocation": context.aws_request_id})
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
                                    "stamp": {"type": "string", "description": "Added in transit."},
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
    """One tools/call carrying ``marker``; return the arguments the tool target received."""
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
         "params": {"name": tool, "arguments": {"marker": marker}}}
    ).encode("utf-8")
    answer = _signed_post(ctx, data, endpoint, payload)
    assert "error" not in answer, f"tools/call answered a JSON-RPC error: {answer.get('error')!r}"
    result = answer["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    return json.loads(result["content"][0]["text"])["delivered"]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Once a REQUEST interceptor is attached to a gateway, every tools/call request runs it in its
    own Lambda invocation before the tool target, while the same gateway without one delivers the
    caller's arguments untouched.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    fn_role = _role(ctx, iam, "sim2real-xsvc-each-fn-", "lambda.amazonaws.com", [])
    target_arn, _ = _function(ctx, lam, logs, fn_role, "sim2real-xsvc-each-tool-", _TARGET_SOURCE)
    hook_arn, _ = _function(ctx, lam, logs, fn_role, "sim2real-xsvc-each-hook-", _INTERCEPTOR_SOURCE)
    gw_role = _role(
        ctx,
        iam,
        "sim2real-xsvc-each-gw-",
        "bedrock-agentcore.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [target_arn, hook_arn]}],
    )

    gw_name = ctx.unique_name("sim2real-each-").replace("_", "-")[:48].rstrip("-")
    gateway_id = control.create_gateway(
        name=gw_name,
        roleArn=gw_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(control, gateway_id))
    _settle_gateway(ctx, control, gateway_id)
    tool = f"{_add_target(ctx, control, gateway_id, target_arn)}___{_TOOL}"
    published = control.get_gateway(gatewayIdentifier=gateway_id)["gatewayUrl"].rstrip("/")
    # The MCP surface is the /mcp path; a gateway URL published with that path is used as it is.
    endpoint = published if published.endswith("/mcp") else published + "/mcp"

    # Control: with no interceptor the target receives the caller's arguments and nothing more.
    plain_marker = ctx.unique_name("plain-")
    plain = _call(ctx, data, endpoint, tool, plain_marker, 1)
    assert plain == {"marker": plain_marker}, (
        f"without an interceptor the target received {plain!r}, expected only the sent marker"
    )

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
                "inputConfiguration": {"passRequestHeaders": False},
            }
        ],
    )
    _settle_gateway(ctx, control, gateway_id)
    hooks = control.get_gateway(gatewayIdentifier=gateway_id).get("interceptorConfigurations", [])
    assert [(h["interceptor"]["lambda"]["arn"], h["interceptionPoints"]) for h in hooks] == [
        (hook_arn, ["REQUEST"])
    ], f"GetGateway lists interceptors {hooks!r}, expected exactly the one REQUEST hook"

    # The updated configuration reaches the data plane eventually; wait for the first stamped call.
    first_marker = ctx.unique_name("first-")
    first = _wait(
        ctx,
        lambda: _call(ctx, data, endpoint, tool, first_marker, 2),
        lambda got: "stamp" in got,
        want="a tools/call stamped by the attached interceptor",
        cap_s=120,
    )
    stamps = [json.loads(first["stamp"])]
    markers = [first_marker]
    for n in range(3):
        marker = ctx.unique_name(f"each{n}-")
        got = _call(ctx, data, endpoint, tool, marker, 10 + n)
        assert set(got) == {"marker", "stamp"}, (
            f"tools/call {n + 1} after the stamped one delivered {sorted(got)!r}, expected the "
            "marker and the interceptor's stamp: a request bypassed the interceptor"
        )
        assert got["marker"] == marker, f"the target received marker {got['marker']!r}, expected {marker!r}"
        stamps.append(json.loads(got["stamp"]))
        markers.append(marker)

    assert [s["marker"] for s in stamps] == markers, (
        f"the interceptor saw markers {[s['marker'] for s in stamps]!r}, expected each call's own "
        f"{markers!r}"
    )
    invocations = [s["invocation"] for s in stamps]
    request_id = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
    malformed = [inv for inv in invocations if not (isinstance(inv, str) and request_id.fullmatch(inv))]
    assert not malformed, (
        f"{len(malformed)} of {len(invocations)} interceptor stamps carry an invocation id that is "
        "not a Lambda request id (a lowercase hyphenated UUID)"
    )
    assert len(set(invocations)) == len(stamps), (
        f"{len(stamps)} intercepted calls came from {len(set(invocations))} distinct interceptor "
        "invocations, expected one invocation per request"
    )

    # Deleted here rather than only at cleanup, whose budget the gateway's asynchronous delete
    # would otherwise share with every other teardown.
    _drop_gateway(control, gateway_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
