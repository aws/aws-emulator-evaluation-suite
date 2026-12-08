"""websocket-route-outside-the-invoke-grant-rejected-until-granted."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.parse
import zipfile

import websocket
from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-route-outside-the-invoke-grant-rejected-until-granted"
GROUP = "websocket"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "chat"

_ROUTER = '''
import json


def handler(event, context):
    rc = event.get("requestContext") or {}
    if rc.get("eventType") != "MESSAGE":
        return {"statusCode": 200}
    return {"statusCode": 200,
            "body": json.dumps({"route": rc.get("routeKey"), "connectionId": rc.get("connectionId")})}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _code_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _ROUTER)
    return buf.getvalue()


def _tls(verify) -> dict:
    """TLS options for websocket-client from ``ctx.http_verify``."""
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"cert_reqs": ssl.CERT_REQUIRED, "ca_certs": verify}
    return {"cert_reqs": ssl.CERT_REQUIRED}


def _presign(ctx, ws_url: str) -> str:
    """Sign the handshake for execute-api in the query string of ``ws_url``."""
    split = urllib.parse.urlsplit(ws_url)
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=urllib.parse.urlunsplit(("https",) + tuple(split[1:])))
    SigV4QueryAuth(creds, "execute-api", ctx.region, expires=300).add_auth(req)
    query = urllib.parse.urlsplit(req.url).query
    return urllib.parse.urlunsplit((split.scheme, split.netloc, split.path, query, ""))


def _connect(ctx, ws_url):
    """Open a signed socket, retrying a handshake refused while the stage and grant settle."""
    failure = None
    for attempt in range(10):
        try:
            return websocket.create_connection(_presign(ctx, ws_url), timeout=30,
                                               sslopt=_tls(ctx.http_verify))
        except websocket.WebSocketBadStatusException as exc:
            failure = exc
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the signed handshake was never upgraded: {failure!r}")


def _exchange(ws, payload: dict) -> dict:
    ws.send(json.dumps(payload))
    return json.loads(ws.recv())


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A message on a WebSocket route the function's invoke grant does not cover gets an Internal
    server error frame while a granted route on the same socket is served, until granted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-control-access-iam.html
    """
    v2 = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-wsgrant-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=policy_arn),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-wsgrant-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _code_zip()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert fn_arn, "the new execution role never became assumable by Lambda"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = v2.create_api(Name=ctx.unique_name("sim2real-xsvc-wsgrant-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action",
                        Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    target = "integrations/" + v2.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY",
        IntegrationUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                        f"{fn_arn}/invocations"),
    )["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="$connect", AuthorizationType="AWS_IAM", Target=target)
    for key in ("granted", "$default"):
        route_id = v2.create_route(ApiId=api_id, RouteKey=key, Target=target,
                                   RouteResponseSelectionExpression="$default")["RouteId"]
        v2.create_route_response(ApiId=api_id, RouteId=route_id, RouteResponseKey="$default")

    def grant(route_key, sid):
        lam.add_permission(
            FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/{_STAGE}/{route_key}",
        )

    grant("$connect", "route-connect")
    grant("granted", "route-granted")
    v2.create_stage(ApiId=api_id, StageName=_STAGE, AutoDeploy=True)

    ws = _connect(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    ctx.on_cleanup(ws.close)

    served = _exchange(ws, {"action": "granted"})
    assert served.get("route") == "granted", f"the granted route answered {served!r}"
    connection_id = served["connectionId"]

    refused = _exchange(ws, {"action": "elsewhere"})
    assert refused.get("message") == "Internal server error", (
        f"the ungranted $default route answered {refused!r}"
    )
    assert sorted(refused) == ["connectionId", "message", "requestId"], (
        f"the error frame carried keys {sorted(refused)!r}"
    )
    assert refused["connectionId"] == connection_id, (
        "the error frame named a different connection than the one the message arrived on"
    )
    still = _exchange(ws, {"action": "granted"})
    assert still == served, f"after the refusal the granted route answered {still!r}"

    grant("$default", "route-default")
    restored = None
    for attempt in range(10):
        restored = _exchange(ws, {"action": "elsewhere"})
        if restored.get("route") == "$default":
            break
        time.sleep(min(2 ** attempt, 10))
    assert restored == {"route": "$default", "connectionId": connection_id}, (
        f"once granted, the $default route answered {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
