"""websocket-invokes-the-function-once-per-message-not-per-connection."""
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

CHECK = "websocket-invokes-the-function-once-per-message-not-per-connection"
GROUP = "websocket"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "live"
_FUNCTION_TIMEOUT_S = 3

_HANDLER = '''
import json


def handler(event, context):
    rc = event.get("requestContext") or {}
    if rc.get("eventType") != "MESSAGE":
        return {"statusCode": 200}
    return {"statusCode": 200, "body": json.dumps({
        "invocation": context.aws_request_id,
        "eventType": rc.get("eventType"),
        "routeKey": rc.get("routeKey"),
        "connectionId": rc.get("connectionId"),
        "messageId": rc.get("messageId"),
        "echo": event.get("body"),
    })}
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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _sslopt(verify) -> dict:
    """websocket-client TLS options honouring ``ctx.http_verify`` (True, False or a CA path)."""
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"cert_reqs": ssl.CERT_REQUIRED, "ca_certs": verify}
    return {"cert_reqs": ssl.CERT_REQUIRED}


def _signed_ws_url(ctx, ws_url: str) -> str:
    """``ws_url`` with an execute-api SigV4 query signature over its https form."""
    parts = urllib.parse.urlsplit(ws_url)
    https_url = urllib.parse.urlunsplit(("https",) + tuple(parts[1:]))
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=https_url)
    SigV4QueryAuth(creds, "execute-api", ctx.region, expires=300).add_auth(req)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urllib.parse.urlsplit(req.url).query, ""))


def _open(ctx, ws_url):
    """Open a signed connection; a fresh stage and grant can refuse the handshake briefly."""
    last = None
    for attempt in range(10):
        try:
            return websocket.create_connection(_signed_ws_url(ctx, ws_url), timeout=30,
                                               sslopt=_sslopt(ctx.http_verify))
        except websocket.WebSocketBadStatusException as exc:
            last = exc
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the signed handshake never upgraded: {last!r}")


@tags("axis:happy-path", "cap:c6", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A WebSocket API invokes its function once per client message, each a separate invocation on
    the same connection; the connection outlives the function's timeout between messages.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-overview.html
    """
    v2 = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-wsmsg-")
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
    logging_policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=logging_policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=logging_policy), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-wsmsg-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _bundle()}, Timeout=_FUNCTION_TIMEOUT_S,
                Tags={"sim2real": CHECK},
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

    api = v2.create_api(Name=ctx.unique_name("sim2real-xsvc-wsmsg-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action",
                        Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    integration = v2.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY",
        IntegrationUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                        f"{fn_arn}/invocations"),
    )["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="$connect", AuthorizationType="AWS_IAM",
                    Target=f"integrations/{integration}")
    default_route = v2.create_route(ApiId=api_id, RouteKey="$default",
                                    RouteResponseSelectionExpression="$default",
                                    Target=f"integrations/{integration}")["RouteId"]
    v2.create_route_response(ApiId=api_id, RouteId=default_route, RouteResponseKey="$default")
    lam.add_permission(
        FunctionName=fn, StatementId="websocket-routes", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )
    v2.create_stage(ApiId=api_id, StageName=_STAGE, AutoDeploy=True)

    ws = _open(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    ctx.on_cleanup(ws.close)
    replies = []
    for n, note in enumerate(("first", "second", "third")):
        if n == 2:
            # fixed-wait: the connection idles past the function's own timeout before the last
            # message, so no single invocation can still be serving it.
            time.sleep(_FUNCTION_TIMEOUT_S + 2)
        sent = json.dumps({"note": note})
        ws.send(sent)
        reply = json.loads(ws.recv())
        assert reply.get("echo") == sent, f"message {note!r} was answered with {reply!r}"
        replies.append(reply)

    kinds = [(r["eventType"], r["routeKey"]) for r in replies]
    assert kinds == [("MESSAGE", "$default")] * 3, f"the invocations were {kinds!r}"
    invocations = {r["invocation"] for r in replies}
    assert len(invocations) == 3, (
        f"3 messages produced {len(invocations)} distinct invocation(s), expected one each"
    )
    message_ids = {r["messageId"] for r in replies}
    assert len(message_ids) == 3, f"3 messages carried {len(message_ids)} distinct messageId(s)"
    connections = {r["connectionId"] for r in replies}
    assert len(connections) == 1, f"one socket reported {len(connections)} connectionId(s)"

    mgmt = ctx.client("apigatewaymanagementapi", endpoint_url=ctx.api_url(api_id, _STAGE))
    live = mgmt.get_connection(ConnectionId=connections.pop())
    assert live["LastActiveAt"] >= live["ConnectedAt"], (
        f"the open connection was last active {live['LastActiveAt']!r} before it connected "
        f"{live['ConnectedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
