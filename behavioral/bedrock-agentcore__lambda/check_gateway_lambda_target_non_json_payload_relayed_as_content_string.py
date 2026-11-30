"""gateway-lambda-target-non-json-payload-relayed-as-content-string."""
from __future__ import annotations

import io
import json
import time
import urllib.parse
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-lambda-target-non-json-payload-relayed-as-content-string"
GROUP = "gateway-lambda-response"
SERVICES = ["bedrock-agentcore", "lambda"]

_MCP_VERSION = "2025-03-26"
_TOOL = "shapeEcho"
# float("nan") serializes to the bare token NaN, which is not JSON; any other shape is an object.
_TARGET_SOURCE = '''
def handler(event, context):
    if event.get("shape") == "nan":
        return float("nan")
    return {"shape": event.get("shape"), "marker": event.get("marker")}
'''

def _budget(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """A wait bounded by the runner's remaining time, never below a floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 90.0))


def _until(ctx, read, done, *, cap_s: float, what: str, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ended")
        time.sleep(pause_s)
        value = read()
    return value


def _teardown(undo, *gone_codes: str):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete ``name`` until several reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _role(ctx, iam, service: str, actions: list[str], resources: list[str]) -> str:
    """A role the given service principal may assume, with one inline grant."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": service},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"
    ))
    return arn


def _function(ctx, lam, logs, role_arn: str, source: str) -> str:
    """A Python function from ``source``; returns its ARN once Active."""
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    attempts = 0
    while True:
        attempts += 1
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="app.handler", Code={"ZipFile": blob.getvalue()}, Timeout=20,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            waiting = exc.response["Error"]["Code"] == "InvalidParameterValueException"
            if not waiting or attempts >= 10 or (ctx.time_left() or 999) < 120:
                raise
            time.sleep(min(2 * attempts, 10))
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"
    ))
    state = _until(
        ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s != "Pending", cap_s=120, what=f"function {name} state",
    )
    assert state == "Active", f"function {name} settled at {state!r}, expected 'Active'"
    return arn


def _status_or_none(read):
    """The resource's status, or None once it reads as not found."""
    try:
        return read()["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_until_gone(read, delete, what: str) -> None:
    """Delete once out of a transitional status, then wait with backoff until it reads as gone."""
    busy = ("CREATING", "UPDATING", "SYNCHRONIZING", "DELETING")
    for attempt in range(10):
        status = _status_or_none(read)
        if status is None:
            return
        if status not in busy:
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        time.sleep(min(2 ** attempt, 15))
    if _status_or_none(read) is not None:
        raise AssertionError(f"{what} still present after teardown")


def _drop_target(ctl, gateway_id: str, target_id: str) -> None:
    _delete_until_gone(
        lambda: ctl.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: ctl.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        f"gateway target {target_id}",
    )


def _drop_gateway(ctl, gateway_id: str) -> None:
    _delete_until_gone(
        lambda: ctl.get_gateway(gatewayIdentifier=gateway_id),
        lambda: ctl.delete_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
    )


def _mcp_url(gateway_url: str) -> str:
    """The gateway's MCP path: the published URL when it names one, else its /mcp path."""
    parts = urllib.parse.urlsplit(gateway_url)
    if parts.path.rstrip("/"):
        return gateway_url
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "/mcp", "", ""))


def _http(ctx) -> urllib3.PoolManager:
    verify = ctx.http_verify
    if verify is False:
        return urllib3.PoolManager(cert_reqs="CERT_NONE")
    if isinstance(verify, str):
        return urllib3.PoolManager(cert_reqs="CERT_REQUIRED", ca_certs=verify)
    return urllib3.PoolManager(cert_reqs="CERT_REQUIRED")


def _post(ctx, url: str, signer_client, method: str, params: dict, rpc_id: int):
    """One SigV4-signed JSON-RPC POST to the gateway; returns (HTTP status, decoded message)."""
    dial, extra = ctx.endpoint_route(url)
    body = json.dumps({"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params})
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _MCP_VERSION,
        **extra,
    }
    req = AWSRequest(method="POST", url=dial, data=body.encode(), headers=headers)
    creds = signer_client._request_signer._credentials.get_frozen_credentials()
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    resp = _http(ctx).request(
        "POST", dial, body=body.encode(), headers=dict(req.headers.items()), retries=False
    )
    text = resp.data.decode("utf-8", "replace").strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"{method} answer is neither JSON nor an event stream: {text[:300]!r}"
        text = frames[-1]
    return resp.status, json.loads(text)


def _tool_text(answer: dict, what: str) -> str:
    """The single text block of a successful tools/call answer."""
    assert "error" not in answer, f"{what} returned a JSON-RPC error: {answer['error']!r}"
    result = answer["result"]
    assert result.get("isError") is not True, f"{what} reported a tool error: {result!r}"
    texts = [c["text"] for c in result["content"] if c.get("type") == "text"]
    assert len(texts) == 1, f"{what} returned {len(texts)} text blocks: {result!r}"
    return texts[0]


def _gateway_with_target(ctx, ctl, gw_role: str, fn_arn: str, tools: list[dict], **extra):
    """A READY IAM-authorized gateway with one READY Lambda target; returns (gateway, target)."""
    gateway = ctl.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-gw-"), roleArn=gw_role,
        authorizerType="AWS_IAM", tags={"sim2real": CHECK}, **extra,
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ctl, gateway_id))
    gw_status = _until(
        ctx, lambda: ctl.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"), cap_s=300, what="gateway status",
    )
    assert gw_status == "READY", f"gateway settled at {gw_status!r}, expected 'READY'"
    assert not (bad := ctx.published_url_mismatch(gateway["gatewayUrl"])), bad
    target_name = ctx.unique_name("sim2real-xsvc-tgt-")
    config = {"mcp": {"lambda": {"lambdaArn": fn_arn, "toolSchema": {"inlinePayload": tools}}}}
    attempts = 0
    while True:
        attempts += 1
        try:
            target = ctl.create_gateway_target(
                gatewayIdentifier=gateway_id, name=target_name, targetConfiguration=config,
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )
            break
        except ClientError as exc:
            # The gateway's new role is not assumable by the service until IAM propagates it.
            err = exc.response["Error"]
            waiting = err["Code"] == "ValidationException" and "AssumeRole" in err["Message"]
            if not waiting or attempts >= 10 or (ctx.time_left() or 999) < 120:
                raise
            time.sleep(min(3 * attempts, 15))
    target_id = target["targetId"]
    ctx.on_cleanup(lambda: _drop_target(ctl, gateway_id, target_id))
    tgt_status = _until(
        ctx,
        lambda: ctl.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        cap_s=300, what="gateway target status",
    )
    assert tgt_status == "READY", f"gateway target settled at {tgt_status!r}, expected 'READY'"
    return gateway, target_name


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A Lambda target's payload that is not valid JSON is relayed, not refused: the tool result's
    text is an object whose "content" string holds the raw payload. A JSON object is relayed as is.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    fn_role = _role(
        ctx, iam, "lambda.amazonaws.com",
        ["logs:CreateLogStream", "logs:PutLogEvents"],
        [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/sim2real-xsvc-fn-*"],
    )
    fn_arn = _function(ctx, lam, logs, fn_role, _TARGET_SOURCE)
    gw_role = _role(
        ctx, iam, "bedrock-agentcore.amazonaws.com", ["lambda:InvokeFunction"], [fn_arn]
    )

    # The function itself succeeds and answers with the bare bytes NaN, read directly.
    direct = lam.invoke(FunctionName=fn_arn, Payload=json.dumps({"shape": "nan"}).encode())
    raw = direct["Payload"].read()
    assert "FunctionError" not in direct and raw == b"NaN", (
        f"a direct invoke returned {raw[:200]!r} with FunctionError "
        f"{direct.get('FunctionError')!r}, expected the bare payload b'NaN' and no error"
    )

    tool = {
        "name": _TOOL,
        "description": "Return a payload of the requested shape.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "shape": {"type": "string", "description": "object or nan."},
                "marker": {"type": "string", "description": "A value to echo."},
            },
            "required": ["shape", "marker"],
        },
    }
    gateway, target_name = _gateway_with_target(ctx, ctl, gw_role, fn_arn, [tool])
    url = _mcp_url(gateway["gatewayUrl"])
    qualified = f"{target_name}___{_TOOL}"

    def call(shape: str, marker: str, rpc_id: int):
        return _post(
            ctx, url, data, "tools/call",
            {"name": qualified, "arguments": {"shape": shape, "marker": marker}}, rpc_id,
        )

    # Positive control: a JSON object is relayed as the tool's text result.
    first = ctx.unique_name("object-")
    status, answer = call("object", first, 1)
    assert status == 200, f"the object call answered HTTP {status}: {answer!r}"
    relayed = json.loads(_tool_text(answer, "the object call"))
    assert relayed == {"shape": "object", "marker": first}, (
        f"the object call relayed {relayed!r}, expected the function's object"
    )

    # A payload that is not JSON is relayed as a successful result wrapping the raw bytes.
    status, answer = call("nan", ctx.unique_name("nan-"), 2)
    wrapped = {
        "jsonrpc": "2.0",
        "id": 2,
        "result": {"isError": False, "content": [{"type": "text", "text": '{"content":"NaN"}'}]},
    }
    assert (status, answer) == (200, wrapped), (
        f"the non-JSON call answered HTTP {status} with {answer!r}, expected HTTP 200 with "
        f"{wrapped!r}"
    )
    assert json.loads(_tool_text(answer, "the non-JSON call")) == {"content": "NaN"}, (
        f"the non-JSON call's text does not decode to the wrapped payload: {answer!r}"
    )

    # The object shape is still relayed as the function's own object afterwards.
    second = ctx.unique_name("object-")
    status, answer = call("object", second, 3)
    assert status == 200, f"the second object call answered HTTP {status}: {answer!r}"
    relayed = json.loads(_tool_text(answer, "the second object call"))
    assert relayed == {"shape": "object", "marker": second}, (
        f"the second object call relayed {relayed!r}, expected the function's object"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
