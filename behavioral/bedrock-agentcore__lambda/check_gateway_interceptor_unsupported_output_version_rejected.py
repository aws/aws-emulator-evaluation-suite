"""gateway-interceptor-unsupported-output-version-rejected."""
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

CHECK = "gateway-interceptor-unsupported-output-version-rejected"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

# On a tools/call whose arguments ask for it, the interceptor answers with an output version the
# gateway does not define; every other request passes through unchanged under version "1.0".
_INTERCEPTOR_SOURCE = """
def handle(event, context):
    body = ((event.get("mcp") or {}).get("gatewayRequest") or {}).get("body") or {}
    args = (body.get("params") or {}).get("arguments") or {}
    version = "2.0" if body.get("method") == "tools/call" and args.get("unsupported") else "1.0"
    return {"interceptorOutputVersion": version, "mcp": {"transformedGatewayRequest": {"body": body}}}
"""

# The target logs the seed it was called with, so a call that never reached it leaves no line.
_TARGET_SOURCE = """
def handle(event, context):
    print("target-called " + str(event.get("seed")))
    return {"seed": event.get("seed")}
"""

_MCP_VERSION = "2025-03-26"
_TOOL = "echoSeed"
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


def _rpc_raw(ctx, url: str, method: str, params: dict) -> tuple[int, str]:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    status, text = _signed_post(ctx, url, payload.encode("utf-8"))
    for attempt in range(6):
        # The gateway role's grant may still be propagating on the first calls.
        if status != 403:
            break
        time.sleep(min(2 ** attempt, 10))
        status, text = _signed_post(ctx, url, payload.encode("utf-8"))
    return status, text


def _parse(text: str) -> dict:
    body = text.strip()
    if not body.startswith("{"):
        frames = [ln[5:].strip() for ln in body.splitlines() if ln.startswith("data:")]
        assert frames, f"the gateway answered neither JSON nor SSE data: {text[:400]!r}"
        body = frames[-1]
    return json.loads(body)


def _rpc(ctx, url: str, method: str, params: dict) -> dict:
    status, text = _rpc_raw(ctx, url, method, params)
    assert status == 200, f"MCP {method} returned HTTP {status}: {text[:400]!r}"
    answer = _parse(text)
    assert "error" not in answer, f"MCP {method} returned a JSON-RPC error: {answer['error']!r}"
    return answer["result"]


def _logged_seeds(logs, group: str) -> list:
    try:
        events = logs.filter_log_events(logGroupName=group, filterPattern='"target-called"')["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["message"].split("target-called ", 1)[1].strip() for e in events]


def _latency(observe, budget_s: float) -> float:
    start = time.monotonic()
    while not observe():
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the accepted call left no target log line in {budget_s:.0f}s")
        time.sleep(2)
    return time.monotonic() - start


def _absent_for(observe, latency_s: float) -> list:
    stop = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= stop:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REQUEST interceptor answering with an interceptorOutputVersion other than "1.0" fails the
    tools/call and the Lambda target is never invoked; the same call under "1.0" reaches it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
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
    target_group = f"/aws/lambda/{target_fn_name}"
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{target_group}"
    iam.put_role_policy(
        RoleName=fn_role,
        PolicyName="target-logs",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                        "Resource": [group_arn, f"{group_arn}:*"],
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _undo(lambda: iam.delete_role_policy(RoleName=fn_role, PolicyName="target-logs"), "NoSuchEntity")
    )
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

    target_name = "seed" + uuid.uuid4().hex[:10]
    tool_schema = {
        "name": _TOOL,
        "description": "Echo a seed back to the caller.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "seed": {"type": "string", "description": "A value echoed back."},
                "unsupported": {"type": "boolean", "description": "Whether the call is refused."},
            },
            "required": ["seed", "unsupported"],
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

    refused_seed = "r" + uuid.uuid4().hex[:15]
    status, text = _rpc_raw(
        ctx, url, "tools/call",
        {"name": qualified, "arguments": {"seed": refused_seed, "unsupported": True}},
    )
    assert status == 500, (
        f"an unsupported interceptor output version gave HTTP {status}, expected 500: {text[:400]!r}"
    )
    refused = _parse(text).get("result") or {}
    assert refused.get("isError") is True, f"the refused call was not a tool error: {refused!r}"
    texts = [c.get("text") for c in refused.get("content") or [] if c.get("type") == "text"]
    want = "InterceptorException - Received invalid response from interceptor"
    assert texts == [want], f"the refused call's message was {texts!r}, expected [{want!r}]"

    accepted_seed = "a" + uuid.uuid4().hex[:15]
    result = _rpc(
        ctx, url, "tools/call",
        {"name": qualified, "arguments": {"seed": accepted_seed, "unsupported": False}},
    )
    assert result.get("isError") is not True, f"the accepted call reported a tool error: {result!r}"
    echoed = [c.get("text") for c in result.get("content") or [] if c.get("type") == "text"]
    assert len(echoed) == 1 and json.loads(echoed[0]).get("seed") == accepted_seed, (
        f"the accepted call's tool output was {echoed!r}, expected seed {accepted_seed!r}"
    )
    latency = _latency(lambda: accepted_seed in _logged_seeds(logs, target_group), _left(ctx, 120.0))
    seen = _absent_for(lambda: _logged_seeds(logs, target_group), latency)
    stray = [seed for seed in seen if seed == refused_seed]
    assert stray == [], f"the refused call still invoked the target {len(stray)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
