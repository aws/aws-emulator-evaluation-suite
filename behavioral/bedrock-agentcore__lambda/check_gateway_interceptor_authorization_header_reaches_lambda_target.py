"""gateway-interceptor-authorization-header-reaches-lambda-target."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-interceptor-authorization-header-reaches-lambda-target"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

# On a tools/call whose arguments ask for it, the interceptor sets an Authorization header and two
# custom headers derived from the call's seed; every other request passes through unchanged.
_INTERCEPTOR_SOURCE = """
def handle(event, context):
    body = ((event.get("mcp") or {}).get("gatewayRequest") or {}).get("body") or {}
    params = body.get("params") or {}
    args = params.get("arguments") or {}
    request = {"body": body}
    if body.get("method") == "tools/call" and args.get("inject"):
        seed = str(args.get("seed", ""))
        request["headers"] = {
            "Authorization": "Bearer " + seed[::-1],
            "x-listed-probe": "listed-" + seed,
            "x-unlisted-probe": "unlisted-" + seed,
        }
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": request}}
"""

# The target reports the headers the gateway propagated to it, with lower-cased names.
_TARGET_SOURCE = """
import json


def handle(event, context):
    custom = getattr(getattr(context, "client_context", None), "custom", None) or {}
    headers = custom.get("bedrockAgentCorePropagatedHeaders") or {}
    if isinstance(headers, str):
        headers = json.loads(headers)
    return {"headers": {str(k).lower(): v for k, v in headers.items()}, "seed": event.get("seed")}
"""

_MCP_VERSION = "2025-03-26"
_TOOL = "reportHeaders"
_SETTLED = {"READY", "FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL"}
_BUSY = {"CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"}


def _trust(principal: str, account: str | None = None) -> str:
    statement = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if account:
        statement["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _undo(fn, *gone: str):
    """A cleanup that treats only the named not-found codes as already deleted."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _left(ctx, cap: float, floor: float = 20.0) -> float:
    remaining = ctx.time_left()
    return cap if remaining is None else max(floor, min(cap, remaining - 30.0))


def _drain_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete the group until three reads in a row miss it."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _undo(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name!r} kept returning for {budget_s}s")
            time.sleep(2)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, logs, name: str, role_arn: str, source: str) -> str:
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{name}"))
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="fn.handle",
                Code={"ZipFile": _zip(source)},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert arn, f"CreateFunction never accepted the new execution role for {name!r}"
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _settle(read, what: str, budget_s: float) -> dict:
    stop = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] in _SETTLED:
            return item
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {item['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove(read, delete, what: str, budget_s: float = 240.0) -> None:
    """Delete once the resource leaves a busy status, then wait for its not-found."""
    stop = time.monotonic() + budget_s
    asked = False
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in _BUSY:
            _undo(delete, "ResourceNotFoundException")()
            asked = True
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {status!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _signed_post(ctx, url: str, payload: bytes) -> tuple[int, str]:
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(
        method="POST",
        url=url,
        data=payload,
        headers={
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": _MCP_VERSION,
        },
    )
    SigV4Auth(frozen, "bedrock-agentcore", ctx.region).add_auth(request)
    verify = ctx.http_verify
    pool = urllib3.PoolManager(
        cert_reqs="CERT_REQUIRED" if verify else "CERT_NONE",
        ca_certs=verify if isinstance(verify, str) else None,
    )
    resp = pool.request(
        "POST", url, body=payload, headers=dict(request.headers.items()), retries=False,
        timeout=urllib3.Timeout(connect=10, read=60),
    )
    return resp.status, resp.data.decode("utf-8", "replace")


def _rpc(ctx, url: str, method: str, params: dict) -> dict:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    status, text = _signed_post(ctx, url, payload.encode("utf-8"))
    for attempt in range(6):
        # The gateway role's grant may still be propagating on the first calls.
        if status != 403:
            break
        time.sleep(min(2 ** attempt, 10))
        status, text = _signed_post(ctx, url, payload.encode("utf-8"))
    assert status == 200, f"MCP {method} returned HTTP {status}: {text[:400]!r}"
    body = text.strip()
    if not body.startswith("{"):
        frames = [ln[5:].strip() for ln in body.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} answered neither JSON nor SSE data: {text[:400]!r}"
        body = frames[-1]
    answer = json.loads(body)
    assert "error" not in answer, f"MCP {method} returned a JSON-RPC error: {answer['error']!r}"
    return answer["result"]


def _tool_output(result: dict) -> dict:
    assert result.get("isError") is not True, f"the tool call reported an error: {result!r}"
    texts = [c.get("text") for c in result.get("content") or [] if c.get("type") == "text"]
    assert len(texts) == 1, f"expected one text block from the tool, got {result!r}"
    return json.loads(texts[0])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An Authorization header a REQUEST interceptor returns reaches the Lambda target without being
    allowlisted, beside an allowlisted custom header; an unlisted one and the caller's own do not.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-headers.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")

    fn_role = ctx.unique_name("sim2real-xsvc-icpt-fn-")[:64]
    gw_role = ctx.unique_name("sim2real-xsvc-icpt-gw-")[:64]
    interceptor_name = ctx.unique_name("sim2real-xsvc-icpt-in-")[:64]
    target_fn_name = ctx.unique_name("sim2real-xsvc-icpt-tg-")[:64]

    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    gw_role_arn = iam.create_role(
        RoleName=gw_role,
        AssumeRolePolicyDocument=_trust("bedrock-agentcore.amazonaws.com", ctx.account),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=gw_role), "NoSuchEntity"))

    interceptor_arn = _make_function(
        ctx, lam, logs, interceptor_name, fn_role_arn, _INTERCEPTOR_SOURCE
    )
    target_arn = _make_function(ctx, lam, logs, target_fn_name, fn_role_arn, _TARGET_SOURCE)

    iam.put_role_policy(
        RoleName=gw_role,
        PolicyName="invoke-own-functions",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": [interceptor_arn, target_arn],
                    },
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _undo(
            lambda: iam.delete_role_policy(RoleName=gw_role, PolicyName="invoke-own-functions"),
            "NoSuchEntity",
        )
    )
    # fixed-wait: IAM propagation of the new gateway role and its inline policy.
    time.sleep(10)

    gateway_name = ("s2rgw" + uuid.uuid4().hex)[:40]
    gateway = control.create_gateway(
        name=gateway_name,
        roleArn=gw_role_arn,
        authorizerType="AWS_IAM",
        protocolType="MCP",
        interceptorConfigurations=[
            {
                "interceptor": {"lambda": {"arn": interceptor_arn}},
                "interceptionPoints": ["REQUEST"],
                "inputConfiguration": {"passRequestHeaders": False},
            }
        ],
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(
        lambda: _remove(
            lambda: control.get_gateway(gatewayIdentifier=gateway_id),
            lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
            f"gateway {gateway_id}",
        )
    )
    ready = _settle(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
        _left(ctx, 240.0),
    )
    assert ready["status"] == "READY", (
        f"gateway settled at {ready['status']!r}: {ready.get('statusReasons')!r}"
    )

    target_name = "hdr" + uuid.uuid4().hex[:10]
    tool_schema = {
        "name": _TOOL,
        "description": "Report the request headers that reached this function.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "seed": {"type": "string", "description": "A value echoed back."},
                "inject": {"type": "boolean", "description": "Whether headers are added."},
            },
            "required": ["seed", "inject"],
        },
    }
    target_id = None
    for attempt in range(8):
        try:
            target_id = control.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=target_name,
                targetConfiguration={
                    "mcp": {
                        "lambda": {
                            "lambdaArn": target_arn,
                            "toolSchema": {"inlinePayload": [tool_schema]},
                        }
                    }
                },
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
                metadataConfiguration={"allowedRequestHeaders": ["x-listed-probe"]},
            )["targetId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A fresh gateway role's trust policy may not be assumable yet.
            if err["Code"] != "ValidationException" or "AssumeRole" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert target_id, "CreateGatewayTarget kept refusing the new gateway role"
    ctx.on_cleanup(
        lambda: _remove(
            lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            f"gateway target {target_id}",
        )
    )
    target = _settle(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        f"gateway target {target_id}",
        _left(ctx, 240.0),
    )
    assert target["status"] == "READY", (
        f"gateway target settled at {target['status']!r}: {target.get('statusReasons')!r}"
    )

    gateway_url = ready.get("gatewayUrl") or gateway.get("gatewayUrl")
    assert gateway_url, f"the gateway published no gatewayUrl: {sorted(ready)!r}"
    url = ctx.endpoint_url(gateway_url.split("/mcp")[0].rstrip("/")) + "/mcp"

    listed = [t["name"] for t in _rpc(ctx, url, "tools/list", {}).get("tools", [])]
    qualified = f"{target_name}___{_TOOL}"
    assert qualified in listed, f"tools/list does not offer {qualified!r}: {listed!r}"

    seed = uuid.uuid4().hex[:16]
    plain = _tool_output(
        _rpc(ctx, url, "tools/call", {"name": qualified, "arguments": {"seed": seed, "inject": False}})
    )
    assert plain.get("seed") == seed, f"the target echoed seed {plain.get('seed')!r}, sent {seed!r}"
    assert "authorization" not in plain.get("headers", {}), (
        "the caller's own Authorization header reached the target: "
        f"{sorted(plain.get('headers', {}))!r}"
    )

    injected = _tool_output(
        _rpc(ctx, url, "tools/call", {"name": qualified, "arguments": {"seed": seed, "inject": True}})
    )
    got = injected.get("headers", {})
    assert got.get("authorization") == f"Bearer {seed[::-1]}", (
        f"the target saw Authorization {got.get('authorization')!r}, expected the interceptor's "
        f"{f'Bearer {seed[::-1]}'!r}"
    )
    assert got.get("x-listed-probe") == f"listed-{seed}", (
        f"the allowlisted header arrived as {got.get('x-listed-probe')!r}"
    )
    assert "x-unlisted-probe" not in got, (
        f"a header outside the allowlist reached the target: {got.get('x-unlisted-probe')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
