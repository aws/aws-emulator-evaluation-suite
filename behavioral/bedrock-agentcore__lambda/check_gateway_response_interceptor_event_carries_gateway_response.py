"""gateway-response-interceptor-event-carries-gateway-response."""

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

CHECK = "gateway-response-interceptor-event-carries-gateway-response"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_TOOL = "echoArgs"
_PROTOCOL = "2025-03-26"

# The tool function hands back exactly the arguments it was called with.
_TOOL_SOURCE = """
import json

def handler(event, context):
    return {"echoed": event}
"""

# Runs at the REQUEST point: it notes what its own event carried inside the tool arguments.
_REQUEST_SOURCE = """
def handler(event, context):
    mcp = event.get("mcp") or {}
    body = dict((mcp.get("gatewayRequest") or {}).get("body") or {})
    if body.get("method") == "tools/call":
        params = dict(body.get("params") or {})
        args = dict(params.get("arguments") or {})
        args["requestPoint"] = {
            "gatewayResponseIsNull": mcp.get("gatewayResponse") is None,
            "hasGatewayRequest": mcp.get("gatewayRequest") is not None,
        }
        params["arguments"] = args
        body["params"] = params
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
"""

# Runs at the RESPONSE point: it appends what its own event carried to the tool result.
_RESPONSE_SOURCE = """
import json

def handler(event, context):
    mcp = event.get("mcp") or {}
    request_body = (mcp.get("gatewayRequest") or {}).get("body") or {}
    response = mcp.get("gatewayResponse")
    body = dict((response or {}).get("body") or {})
    if request_body.get("method") == "tools/call" and isinstance(body.get("result"), dict):
        nonce = ((request_body.get("params") or {}).get("arguments") or {}).get("nonce")
        seen = {
            "gatewayResponseIsNull": response is None,
            "statusCode": (response or {}).get("statusCode"),
            "bodyCarriesNonce": bool(nonce) and nonce in json.dumps(body.get("result")),
        }
        result = dict(body["result"])
        content = list(result.get("content") or [])
        content.append({"type": "text", "text": json.dumps({"responsePoint": seen})})
        result["content"] = content
        body["result"] = result
    out = {"body": body}
    if response is not None and response.get("statusCode") is not None:
        out["statusCode"] = response["statusCode"]
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": out}}
"""


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    """A wait no longer than the runner allows, never below the floor."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(floor_s, min(want_s, left - 60.0))


def _poll(probe, done, *, budget_s, every_s=2.0, what):
    """Read until ``done`` holds; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last {last!r}")
        time.sleep(every_s)


def _gone(undo, *codes):
    """A cleanup whose failure raises unless the error is the resource's own not-found."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _zip(source: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", source)
    return raw.getvalue()


def _role(ctx, iam, principal: str, policy: dict | None, account: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-icpt-")[:64]
    statement = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if principal.startswith("bedrock-agentcore"):
        statement["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _gone(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"
            )
        )
    return name, arn


def _function(ctx, lam, role_arn: str, source: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-icpt-fn-")[:64]
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime=_RUNTIME,
                Role=role_arn,
                Handler="fn.handler",
                Code={"ZipFile": _zip(source)},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A fresh execution role is not assumable at once; nothing else is retried.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2**attempt, 10))
    assert arn, f"CreateFunction never accepted the new execution role for {name!r}"
    ctx.on_cleanup(
        _gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    state = _poll(
        lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"),
        budget_s=_budget(ctx, 120.0),
        what=f"function {name} leaving Pending",
    )
    assert state == "Active", f"function {name} reached State {state!r}, expected 'Active'"
    return arn


def _delete_gateway(control, gateway_id: str, budget_s: float) -> None:
    """Delete each target, then the gateway, waiting until each read answers not-found."""
    end = time.monotonic() + budget_s

    def settle(read, delete, what):
        sent = False
        while True:
            try:
                status = read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
                delete()
                sent = True
            if time.monotonic() > end:
                raise AssertionError(f"{what} still present ({status!r}) after {budget_s:.0f}s")
            time.sleep(2)

    try:
        pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
        target_ids = [t["targetId"] for page in pages for t in page.get("items", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in target_ids:
        settle(
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t)[
                "status"
            ],
            lambda t=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            f"gateway target {tid}",
        )
    settle(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
    )


def _signing_credentials(client):
    """The credentials the ctx client signs with, so raw requests act as the same principal."""
    creds = client._request_signer._credentials
    return creds.get_frozen_credentials() if hasattr(creds, "get_frozen_credentials") else creds


def _rpc(ctx, url: str, creds, method: str, params: dict, rid: int) -> dict:
    """One SigV4-signed JSON-RPC POST to the gateway's MCP endpoint, its decoded answer."""
    payload = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}).encode()
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL,
    }
    req = AWSRequest(method="POST", url=url, data=payload, headers=dict(headers))
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    dial, route = ctx.endpoint_route(url)
    resp = urllib3.PoolManager().request(
        "POST", dial, body=payload, headers={**dict(req.headers.items()), **route}, retries=False
    )
    text = resp.data.decode("utf-8", "replace").strip()
    assert resp.status == 200, f"MCP {method} answered HTTP {resp.status}: {text[:300]!r}"
    if text.startswith("{"):
        return json.loads(text)
    frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
    assert frames, f"MCP {method} answer is neither JSON nor SSE data frames: {text[:300]!r}"
    return json.loads(frames[-1])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A gateway invokes its REQUEST interceptor with no gatewayResponse in the event and its
    RESPONSE interceptor with a non-null gatewayResponse holding the target's real output.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    _, fn_role = _role(ctx, iam, "lambda.amazonaws.com", None, account)
    tool_arn = _function(ctx, lam, fn_role, _TOOL_SOURCE)
    request_arn = _function(ctx, lam, fn_role, _REQUEST_SOURCE)
    response_arn = _function(ctx, lam, fn_role, _RESPONSE_SOURCE)

    invoke = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "lambda:InvokeFunction",
                "Resource": [tool_arn, request_arn, response_arn],
            }
        ],
    }
    _, gw_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", invoke, account)

    gw_name = ctx.unique_name("sim2real-xsvc-icpt-gw-")[:48].rstrip("-")
    created = control.create_gateway(
        name=gw_name,
        roleArn=gw_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[
            {
                "interceptor": {"lambda": {"arn": request_arn}},
                "interceptionPoints": ["REQUEST"],
                "inputConfiguration": {"passRequestHeaders": False},
            },
            {
                "interceptor": {"lambda": {"arn": response_arn}},
                "interceptionPoints": ["RESPONSE"],
                "inputConfiguration": {"passRequestHeaders": False},
            },
        ],
        tags={"sim2real": CHECK},
    )
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(lambda: _delete_gateway(control, gateway_id, _budget(ctx, 300.0, 60.0)))
    status = _poll(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED"),
        budget_s=_budget(ctx, 240.0),
        what=f"gateway {gateway_id} leaving CREATING",
    )
    assert status == "READY", f"gateway {gateway_id} reached {status!r}, expected 'READY'"
    gateway_url = control.get_gateway(gatewayIdentifier=gateway_id)["gatewayUrl"]
    assert not (bad := ctx.published_url_mismatch(gateway_url)), bad

    target_name = ctx.unique_name("sim2real-xsvc-tgt-")[:40].rstrip("-")
    target_args = {
        "gatewayIdentifier": gateway_id,
        "name": target_name,
        "targetConfiguration": {
            "mcp": {
                "lambda": {
                    "lambdaArn": tool_arn,
                    "toolSchema": {
                        "inlinePayload": [
                            {
                                "name": _TOOL,
                                "description": "Return the arguments it was called with.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"nonce": {"type": "string"}},
                                    "required": ["nonce"],
                                },
                            }
                        ]
                    },
                }
            }
        },
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }

    def _create_target():
        try:
            return control.create_gateway_target(**target_args)
        except ClientError as exc:
            err = exc.response["Error"]
            # The new gateway role's trust or invoke grant may not have propagated yet; only
            # those two refusals are retried.
            msg = err.get("Message", "")
            if err["Code"] == "ValidationException" and (
                "AssumeRole" in msg or "lacks permission to invoke" in msg
            ):
                return None
            raise

    # poll-interval: each retry is a create, so it is spaced to stay under the mutating-call bound.
    target = _poll(
        _create_target,
        lambda r: r is not None,
        budget_s=_budget(ctx, 120.0),
        every_s=5.0,
        what="CreateGatewayTarget accepting the gateway role",
    )
    target_id = target["targetId"]
    t_status = _poll(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)[
            "status"
        ],
        lambda s: s in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"),
        budget_s=_budget(ctx, 180.0),
        what=f"target {target_id} leaving CREATING",
    )
    assert t_status == "READY", f"target {target_id} reached {t_status!r}, expected 'READY'"

    url = (
        gateway_url
        if gateway_url.rstrip("/").endswith("/mcp")
        else gateway_url.rstrip("/") + "/mcp"
    )
    creds = _signing_credentials(agentcore)
    tool = f"{target_name}___{_TOOL}"
    nonce = ctx.unique_name("n")

    def _call():
        answer = _rpc(
            ctx, url, creds, "tools/call", {"name": tool, "arguments": {"nonce": nonce}}, 7
        )
        result = answer.get("result") or {}
        # The gateway role's invoke grant may still be propagating; that shows as a tool error.
        return None if ("error" in answer or result.get("isError")) else answer

    answer = _poll(
        _call,
        lambda a: a is not None,
        budget_s=_budget(ctx, 120.0),
        every_s=2.0,
        what=f"tools/call of {tool} succeeding",
    )
    content = answer["result"].get("content") or []
    texts = [c.get("text") for c in content if c.get("type") == "text"]
    assert len(texts) == 2, f"expected the tool text plus one appended block, got {texts!r}"

    echoed = json.loads(texts[0])
    echoed = echoed.get("echoed", echoed)
    assert echoed.get("nonce") == nonce, f"the tool echoed {echoed!r}, expected nonce {nonce!r}"
    assert echoed.get("requestPoint") == {
        "gatewayResponseIsNull": True,
        "hasGatewayRequest": True,
    }, (
        f"the REQUEST interceptor's event should carry gatewayRequest and no gatewayResponse; "
        f"it reported {echoed.get('requestPoint')!r}"
    )

    seen = json.loads(texts[1]).get("responsePoint")
    assert seen == {"gatewayResponseIsNull": False, "statusCode": 200, "bodyCarriesNonce": True}, (
        "the RESPONSE interceptor's event should carry a non-null gatewayResponse with status 200 "
        f"whose body holds the target's output; it reported {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
