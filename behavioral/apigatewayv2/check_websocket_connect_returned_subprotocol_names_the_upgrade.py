"""websocket-connect-returned-subprotocol-names-the-upgrade."""

from __future__ import annotations

import io
import json
import ssl
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-connect-returned-subprotocol-names-the-upgrade"
GROUP = "websocket-connect"
SERVICES = ["apigatewayv2"]

_TAG = {"sim2real": CHECK}
_STAGE = "live"
_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# $connect accepts the last offered subprotocol named "ok-..." and answers 400 when none is.
_HANDLER = """
import json

def handler(event, context):
    rc = event.get("requestContext") or {}
    if rc.get("routeKey") == "$connect":
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        offered = [p.strip() for p in headers.get("sec-websocket-protocol", "").split(",")]
        chosen = [p for p in offered if p.startswith("ok-")]
        if not chosen:
            return {"statusCode": 400}
        return {"statusCode": 200, "headers": {"Sec-WebSocket-Protocol": chosen[-1]}}
    return {"statusCode": 200, "body": json.dumps({"route": rc.get("routeKey")})}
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
    role_name = ctx.unique_name("sim2real-wsproto-fn-")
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
    name = ctx.unique_name("sim2real-wsproto-fn-")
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
        Name=ctx.unique_name("sim2real-wsproto-"),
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


def _refused(ctx, url: str, **options) -> tuple[int, str]:
    """(status, body) of an upgrade API Gateway refuses; an accepted upgrade fails the check."""
    import websocket

    try:
        ws = websocket.create_connection(url, timeout=15, sslopt=_sslopt(ctx), **options)
    except websocket.WebSocketBadStatusException as exc:
        body = exc.resp_body.decode() if isinstance(exc.resp_body, bytes) else exc.resp_body
        return exc.status_code, body or ""
    ws.close()
    raise AssertionError(
        f"the upgrade to {url.rsplit('?', 1)[-1]!r} was accepted, expected a refusal"
    )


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
    """The subprotocol a $connect integration returns in Sec-WebSocket-Protocol is the one the
    upgrade answer names; an upgrade offering none the integration accepts is refused with 400.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/websocket-connect-route-subprotocol.html
    """
    gw = ctx.client("apigatewayv2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_arn = _function(ctx, iam, lam, logs)
    api = _api(ctx, gw, lam, fn_arn)
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    token = ctx.unique_name("p").replace("_", "-").lower()
    offered = [f"x-{token}", f"ok-{token}", f"y-{token}"]

    ws = _open(ctx, url, subprotocols=offered)
    try:
        chosen = ws.getsubprotocol()
        ws.send(json.dumps({"action": "ping"}))
        reply = json.loads(ws.recv())
    finally:
        ws.close()
    assert chosen == f"ok-{token}", (
        f"the upgrade answer named subprotocol {chosen!r}, expected the one $connect returned"
    )
    assert reply == {"route": "$default"}, f"the negotiated connection replied {reply!r}"

    got = _refused(ctx, url, subprotocols=[f"x-{token}"])
    assert got == (400, ""), f"an upgrade offering no accepted subprotocol was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
