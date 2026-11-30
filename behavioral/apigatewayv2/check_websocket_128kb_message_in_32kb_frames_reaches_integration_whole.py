"""websocket-128kb-message-in-32kb-frames-reaches-integration-whole."""

from __future__ import annotations

import io
import json
import ssl
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-128kb-message-in-32kb-frames-reaches-integration-whole"
GROUP = "websocket-connect"
SERVICES = ["apigatewayv2"]

_TAG = {"sim2real": CHECK}
_STAGE = "live"
_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

#: The documented ceilings: 32 KB per frame, 128 KB per message.
_FRAME = 32 * 1024
_MESSAGE = 128 * 1024

# $default reports the length and SHA-256 of the body it received.
_HANDLER = """
import hashlib
import json

def handler(event, context):
    rc = event.get("requestContext") or {}
    if rc.get("routeKey") == "$default":
        body = (event.get("body") or "").encode()
        return {"statusCode": 200,
                "body": json.dumps({"len": len(body), "sha256": hashlib.sha256(body).hexdigest()})}
    return {"statusCode": 200}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(2)


def _wait_budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 60))


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, iam, lam, logs) -> str:
    """A Python function with its own execution role; returns its ARN."""
    role_name = ctx.unique_name("sim2real-wsframes-fn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_BASIC_EXEC)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_BASIC_EXEC),
            "NoSuchEntity",
        )
    )
    name = ctx.unique_name("sim2real-wsframes-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + _wait_budget(ctx, 90)
    attempt = 0
    while True:
        attempt += 1
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip()},
                Timeout=10,
                Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if attempt >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 * attempt, 8))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    return arn


def _deploy(ctx, gw, api_id: str) -> None:
    gw.create_stage(ApiId=api_id, StageName=_STAGE, Tags=_TAG)
    dep = gw.create_deployment(ApiId=api_id, StageName=_STAGE)["DeploymentId"]
    deadline = time.monotonic() + _wait_budget(ctx, 60)
    while True:
        status = gw.get_deployment(ApiId=api_id, DeploymentId=dep)["DeploymentStatus"]
        if status != "PENDING":
            break
        assert time.monotonic() < deadline, "the deployment stayed PENDING"
        time.sleep(2)
    assert status == "DEPLOYED", f"the deployment ended {status!r}, expected DEPLOYED"


def _sslopt(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _api(ctx, gw, lam, fn_arn: str) -> dict:
    """A WebSocket API whose $connect and $default routes proxy to the function, deployed."""
    api = gw.create_api(
        Name=ctx.unique_name("sim2real-wsframes-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags=_TAG,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn,
        StatementId="apigw",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )
    integ = gw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationUri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )["IntegrationId"]
    gw.create_route(ApiId=api_id, RouteKey="$connect", Target=f"integrations/{integ}")
    default = gw.create_route(
        ApiId=api_id,
        RouteKey="$default",
        Target=f"integrations/{integ}",
        RouteResponseSelectionExpression="$default",
    )["RouteId"]
    gw.create_route_response(ApiId=api_id, RouteId=default, RouteResponseKey="$default")
    _deploy(ctx, gw, api_id)
    return api


def _open(ctx, url: str, **options):
    """An upgrade the check expects to be served, retried while the new stage settles."""
    import websocket

    deadline = time.monotonic() + _wait_budget(ctx, 90)
    attempt = 0
    while True:
        attempt += 1
        try:
            return websocket.create_connection(url, timeout=15, sslopt=_sslopt(ctx), **options)
        except (websocket.WebSocketException, OSError) as exc:
            if attempt >= 10 or time.monotonic() > deadline:
                raise AssertionError(f"the upgrade was never served: {exc!r}") from exc
            time.sleep(min(2 * attempt, 8))


def _send_in_frames(ws, text: str) -> int:
    """Send ``text`` as one message in frames of at most 32 KB; returns the frame count."""
    import websocket

    data = text.encode()
    chunks = [data[i : i + _FRAME] for i in range(0, len(data), _FRAME)]
    for i, chunk in enumerate(chunks):
        opcode = websocket.ABNF.OPCODE_TEXT if i == 0 else websocket.ABNF.OPCODE_CONT
        ws.send_frame(websocket.ABNF.create_frame(chunk, opcode, fin=int(i == len(chunks) - 1)))
    return len(chunks)


def _payload(seed: str, size: int) -> str:
    return (seed * (size // len(seed) + 1))[:size]


@tags(
    "axis:happy-path",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A 128 KB message sent as four 32 KB frames reaches the route's integration as one body of
    exactly those bytes, and one byte more closes the connection with 1009.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-execution-service-websocket-limits-table.html
    """
    import hashlib

    import websocket

    gw = ctx.client("apigatewayv2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_arn = _function(ctx, iam, lam, logs)
    api = _api(ctx, gw, lam, fn_arn)
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    seed = ctx.unique_name("frames-") + ":"

    at_limit = _payload(seed, _MESSAGE)
    ws = _open(ctx, url)
    try:
        frames = _send_in_frames(ws, at_limit)
        reply = json.loads(ws.recv())
    finally:
        ws.close()
    assert frames == 4, f"the 128 KB message went out in {frames} frames, expected 4"
    want = {"len": _MESSAGE, "sha256": hashlib.sha256(at_limit.encode()).hexdigest()}
    assert reply == want, (
        f"the integration saw len {reply.get('len')!r}, expected one {_MESSAGE}-byte body with "
        f"the sent digest (digest matched: {reply.get('sha256') == want['sha256']})"
    )

    over = _payload(seed, _MESSAGE + 1)
    ws = _open(ctx, url)
    try:
        frames = _send_in_frames(ws, over)
        opcode, data = ws.recv_data(control_frame=True)
    finally:
        ws.close()
    assert frames == 5, f"the over-limit message went out in {frames} frames, expected 5"
    assert opcode == websocket.ABNF.OPCODE_CLOSE, (
        f"one byte past 128 KB answered opcode {opcode!r} ({data[:80]!r}), expected a close"
    )
    code = int.from_bytes(data[:2], "big")
    assert (code, data[2:].decode()) == (1009, "Message too big"), (
        f"the over-limit message was closed with {code!r} {data[2:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
