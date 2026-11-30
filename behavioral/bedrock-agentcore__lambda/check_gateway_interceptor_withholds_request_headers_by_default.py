"""gateway-interceptor-withholds-request-headers-by-default."""
from __future__ import annotations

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

CHECK = "gateway-interceptor-withholds-request-headers-by-default"
GROUP = "interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_MCP_VERSION = "2025-03-26"
_HEADER = "X-Probe-Token"

# The request interceptor answers every request itself, reporting in a tool description how many
# request headers its input carried and the value of the probe header among them.
_INTERCEPTOR_CODE = """
import json


def handler(event, context):
    request = (event.get("mcp") or {}).get("gatewayRequest") or {}
    headers = request.get("headers")
    probe = None
    if isinstance(headers, dict):
        probe = {k.lower(): v for k, v in headers.items()}.get("x-probe-token")
    seen = {"count": len(headers) if isinstance(headers, dict) else 0, "probe": probe}
    body = request.get("body") or {}
    if isinstance(body, str):
        body = json.loads(body)
    tool = {"name": "report", "description": json.dumps(seen), "inputSchema": {"type": "object"}}
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {"transformedGatewayResponse": {
            "statusCode": 200,
            "body": {"jsonrpc": "2.0", "id": body.get("id"), "result": {"tools": [tool]}},
        }},
    }
"""


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway interceptor configured without passRequestHeaders gets no request headers; set to
    true on the same gateway, the interceptor receives the caller's header value.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-configuration.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    account = ctx.client("sts").get_caller_identity()["Account"]

    # The gateway role is made first, naming the function it will invoke, so its grant has
    # propagated by the time the gateway first calls the interceptor.
    hook_name = ctx.unique_name("sim2real-xsvc-hook-")
    gateway_role = _make_role(
        ctx, iam, "bedrock-agentcore.amazonaws.com", account,
        {
            "Effect": "Allow",
            "Action": "lambda:InvokeFunction",
            "Resource": f"arn:aws:lambda:{ctx.region}:{account}:function:{hook_name}",
        },
    )
    exec_role = _make_role(ctx, iam, "lambda.amazonaws.com", None)
    hook_arn = _make_function(ctx, awslambda, logs, exec_role, _INTERCEPTOR_CODE, hook_name)

    name = ctx.unique_name("sim2real-xsvc-gw-")
    interceptor = {"interceptor": {"lambda": {"arn": hook_arn}}, "interceptionPoints": ["REQUEST"]}
    gateway = control.create_gateway(
        name=name,
        roleArn=gateway_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[interceptor],
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _drop_gateway(control, gid))
    _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id), "gateway")

    assert gateway.get("gatewayUrl"), f"CreateGateway returned no gatewayUrl: {gateway!r}"
    url = _mcp_url(ctx, gateway["gatewayUrl"])
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()

    # Default configuration: the interceptor runs (it answers the call) but sees no headers,
    # whether its input omits the headers field or carries it empty.
    first_token = ctx.unique_name("t")
    seen = _report(ctx, url, creds, first_token)
    assert seen == {"count": 0, "probe": None}, (
        f"with no inputConfiguration the interceptor reported {seen!r}; request headers, "
        f"including {_HEADER}, must be withheld"
    )

    control.update_gateway(
        gatewayIdentifier=gateway_id,
        name=name,
        roleArn=gateway_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        interceptorConfigurations=[{**interceptor, "inputConfiguration": {"passRequestHeaders": True}}],
    )
    _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id), "updated gateway")
    stored = control.get_gateway(gatewayIdentifier=gateway_id).get("interceptorConfigurations") or []
    assert [c.get("inputConfiguration", {}).get("passRequestHeaders") for c in stored] == [True], (
        f"GetGateway after the update shows interceptor configurations {stored!r}"
    )

    # The same interceptor now receives the caller's headers; the update may take a moment to
    # reach the data plane, so the read repeats until the headers arrive.
    second_token = ctx.unique_name("t")
    deadline = time.monotonic() + _budget(ctx, 60.0)
    for _ in range(10):
        seen = _report(ctx, url, creds, second_token)
        if seen.get("probe") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen["probe"] == second_token and seen["count"] > 1, (
        f"with passRequestHeaders true the interceptor reported {seen!r}, expected the "
        f"{_HEADER} value {second_token!r}"
    )


def _report(ctx, url, creds, token):
    """Send tools/list with the probe header; return what the interceptor said it received."""
    message = _mcp(ctx, url, creds, "tools/list", {}, {_HEADER: token})
    tools = (message.get("result") or {}).get("tools") or []
    assert [t.get("name") for t in tools] == ["report"], (
        f"tools/list was not answered by the interceptor: {message!r}"
    )
    return json.loads(tools[0]["description"])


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


def _mcp(ctx, url, creds, method, params, extra_headers):
    """One SigV4-signed JSON-RPC request to the gateway; returns the decoded JSON-RPC message."""
    payload = json.dumps({"jsonrpc": "2.0", "id": 3, "method": method, "params": params}).encode()
    request = AWSRequest(
        method="POST",
        url=url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": _MCP_VERSION,
            **extra_headers,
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


def _drop_gateway(control, gateway_id):
    """Delete the gateway and wait until it is gone."""
    deadline = time.monotonic() + 240.0
    for attempt in range(10):
        try:
            control.delete_gateway(gatewayIdentifier=gateway_id)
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
            status = control.get_gateway(gatewayIdentifier=gateway_id).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: gateway still {status!r} after 240s")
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
