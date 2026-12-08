"""websocket-http-proxy-route-relays-the-backend-reply-only-with-a-route-response."""
from __future__ import annotations

import io
import json
import ssl
import time
import zipfile

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-http-proxy-route-relays-the-backend-reply-only-with-a-route-response"
GROUP = "websocket"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "edge"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}

# The HTTP backend: a function behind an HTTP API that reports the request it received.
_BACKEND = '''
import json


def handler(event, context):
    http = (event.get("requestContext") or {}).get("http") or {}
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps({"method": http.get("method"), "path": event.get("rawPath"),
                                "body": event.get("body")})}
'''


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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


def _wait(probe, done, *, timeout_s: float, what: str, interval_s: float = 2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {timeout_s}s, last {last!r}")
        time.sleep(interval_s)


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"cert_reqs": ssl.CERT_REQUIRED, "ca_certs": verify}
    return {"cert_reqs": ssl.CERT_REQUIRED}


def _open(ctx, url: str):
    """A socket on ``url``; a refused handshake is retried while the new stage settles."""
    last = None
    for attempt in range(12):
        try:
            return websocket.create_connection(url, timeout=30, sslopt=_sslopt(ctx.http_verify))
        except (websocket.WebSocketBadStatusException, OSError) as exc:
            last = exc
            time.sleep(min(2 + attempt, 8))
    raise AssertionError(f"the WebSocket handshake at the stage never succeeded: {last!r}")


def _backend(ctx) -> str:
    """An HTTP API whose $default route is a reporting function; returns its endpoint."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    v2 = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-behav-wsrelay-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                      "logs:PutLogEvents"], "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="logs", PolicyDocument=json.dumps(logs_policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="logs"),
                             "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _BACKEND)

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags=_TAGS)
        except ClientError as exc:
            # A new execution role is not assumable at once (IAM propagation).
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    fn_arn = _wait(create, lambda r: r is not None, timeout_s=120, interval_s=5,
                   what="create_function once the role is assumable")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait(lambda: lam.get_function_configuration(FunctionName=name)["State"],
          lambda s: s == "Active", timeout_s=120, what="backend function Active")
    http = v2.create_api(Name=name, ProtocolType="HTTP", Target=fn_arn, Tags=_TAGS)
    http_id = http["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=http_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=name, StatementId="http-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{http_id}/*")
    return http["ApiEndpoint"]


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A frame on a custom route with an HTTP_PROXY integration is POSTed to the backend as its body
    and the backend's reply comes back as a frame; the twin route without a route response is silent.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-integration-requests.html
    """
    v2 = ctx.client("apigatewayv2")
    backend = _backend(ctx)
    api = v2.create_api(Name=ctx.unique_name("sim2real-behav-wsrelay-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    for key, path, answered in (("relay", "/inbound/relay", True), ("quiet", "/inbound/quiet", False)):
        integ = v2.create_integration(
            ApiId=api_id, IntegrationType="HTTP_PROXY", IntegrationMethod="POST",
            IntegrationUri=backend + path)["IntegrationId"]
        extra = {"RouteResponseSelectionExpression": "$default"} if answered else {}
        route = v2.create_route(ApiId=api_id, RouteKey=key, Target=f"integrations/{integ}", **extra)
        if answered:
            v2.create_route_response(ApiId=api_id, RouteId=route["RouteId"],
                                     RouteResponseKey="$default")
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    v2.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=deployment, Tags=_TAGS)
    _wait(lambda: v2.get_deployment(ApiId=api_id, DeploymentId=deployment)["DeploymentStatus"],
          lambda s: s != "PENDING", timeout_s=60, what="deployment leaves PENDING")

    ws = _open(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    ctx.on_cleanup(ws.close)

    frame = json.dumps({"action": "relay", "item": "parcel-17"})
    started = time.monotonic()
    ws.send(frame)
    ws.settimeout(30)
    reply = json.loads(ws.recv())
    latency = time.monotonic() - started
    assert reply == {"method": "POST", "path": "/inbound/relay", "body": frame}, (
        f"the relay route answered {reply!r}; expected the backend's report of POST /inbound/relay "
        f"with the frame as its body"
    )

    ws.send(json.dumps({"action": "quiet", "item": "parcel-18"}))
    window = max(10.0, 3 * latency)
    ws.settimeout(window)
    try:
        late = ws.recv()
    except websocket.WebSocketTimeoutException:
        late = None
    assert late is None, f"the route without a route response sent a frame back: {late!r}"

    ws.settimeout(30)
    ws.send(frame)
    again = json.loads(ws.recv())
    assert again == reply, f"the relay route answered {again!r} after the silent route, expected {reply!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
