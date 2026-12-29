"""websocket-iam-route-grant-without-connect-grant-rejected."""
from __future__ import annotations

import io
import json
import ssl
import time
import zipfile
from urllib.parse import urlsplit, urlunsplit

import websocket
from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-iam-route-grant-without-connect-grant-rejected"
GROUP = "websocket-authorization"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "live"
_ROUTE = "ping"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_options(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60.0))


def _role(ctx, iam, label: str, principal: dict, statements: list) -> str:
    """A role ``principal`` may assume, carrying only ``statements`` inline; returns its ARN."""
    name = ctx.unique_name(f"sim2real-wsiam-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if not statements:
        return arn
    iam.put_role_policy(
        RoleName=name,
        PolicyName="invoke",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="invoke"), "NoSuchEntity"
        )
    )
    return arn


def _assume(ctx, sts, role_arn: str) -> Credentials:
    """Session credentials of ``role_arn``, retrying while a new role's trust is not yet visible."""
    delay = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="ws-caller")["Credentials"]
            return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError("unreachable")


def _presigned(ctx, ws_url: str, creds: Credentials) -> str:
    """``ws_url`` carrying a SigV4 query signature for execute-api; the scheme is signed as https."""
    parts = urlsplit(ws_url)
    scheme = {"wss": "https", "ws": "http"}[parts.scheme]
    req = AWSRequest(method="GET", url=urlunsplit((scheme,) + tuple(parts[1:])))
    SigV4QueryAuth(creds, "execute-api", ctx.region, expires=300).add_auth(req)
    return urlunsplit((parts.scheme,) + tuple(urlsplit(req.url)[1:]))


def _open(url: str, sslopt: dict):
    """(socket, None) on an upgrade; (None, (status, body)) on a refused handshake."""
    try:
        return websocket.create_connection(url, timeout=15, sslopt=sslopt), None
    except websocket.WebSocketBadStatusException as exc:
        body = exc.resp_body.decode() if isinstance(exc.resp_body, bytes) else exc.resp_body
        return None, (exc.status_code, body)
    except (websocket.WebSocketException, OSError):
        return None, (None, None)


def _open_when_served(ctx, url: str, sslopt: dict):
    """Upgrade ``url``, retrying while a new stage or a new role's grant is not yet served."""
    deadline = time.monotonic() + _left(ctx, 180.0)
    delay, last = 2.0, None
    for _ in range(10):
        sock, last = _open(url, sslopt)
        if sock is not None:
            return sock
        # Only no answer, 403 (a grant not yet effective) or 404 (a stage not yet served) is
        # warm-up; any other status, a server error included, is the answer.
        if last[0] not in (None, 403, 404) or time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)
    raise AssertionError(f"the upgrade allowed to invoke $connect was never served: {last!r}")


def _connect_function(ctx, iam, lam) -> str:
    """A function that accepts every connection; its role grants nothing, so it writes no logs."""
    role_arn = _role(ctx, iam, "fn", {"Service": "lambda.amazonaws.com"}, [])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return {'statusCode': 200}\n")
    name = ctx.unique_name("sim2real-wsiam-connect-")[:64]
    delay = 2.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=10,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _mock_integration(agw, api_id: str) -> str:
    return agw.create_integration(
        ApiId=api_id,
        IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"]


@tags(
    "axis:rejection",
    "cap:c6",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A SigV4 upgrade by a caller allowed a WebSocket message route but not $connect is refused
    with 403 naming $connect, while a twin caller also allowed $connect connects and is served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-control-access-iam.html
    """
    agw = ctx.client("apigatewayv2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    lam = ctx.client("lambda")

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-wsiam-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: agw.delete_api(ApiId=a), "NotFoundException"))

    fn_arn = _connect_function(ctx, iam, lam)
    lam.add_permission(
        FunctionName=fn_arn,
        StatementId="connect",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/$connect",
    )
    connect_integ = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationUri=(
            f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
        ),
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey="$connect",
        AuthorizationType="AWS_IAM",
        Target=f"integrations/{connect_integ}",
    )
    ping_integ = _mock_integration(agw, api_id)
    agw.create_integration_response(
        ApiId=api_id,
        IntegrationId=ping_integ,
        IntegrationResponseKey="$default",
        ResponseTemplates={"$default": '{"route": "$context.routeKey"}'},
        TemplateSelectionExpression="\\$default",
    )
    ping_route = agw.create_route(
        ApiId=api_id,
        RouteKey=_ROUTE,
        RouteResponseSelectionExpression="$default",
        Target=f"integrations/{ping_integ}",
    )["RouteId"]
    agw.create_route_response(ApiId=api_id, RouteId=ping_route, RouteResponseKey="$default")
    agw.create_stage(ApiId=api_id, StageName=_STAGE)
    agw.create_deployment(ApiId=api_id, StageName=_STAGE)

    base = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/{_STAGE}"
    route_grant = {"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": f"{base}/{_ROUTE}"}
    caller = _role(ctx, iam, "route", {"AWS": f"arn:aws:iam::{ctx.account}:root"}, [route_grant])
    caller_name = caller.split("/")[-1]

    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    sslopt = _ssl_options(ctx.http_verify)
    # A twin caller whose policy differs only by also allowing $connect connects and is served.
    connect_grant = dict(route_grant, Resource=f"{base}/$connect")
    control = _role(
        ctx, iam, "ctl", {"AWS": f"arn:aws:iam::{ctx.account}:root"}, [route_grant, connect_grant]
    )
    control_sock = _open_when_served(ctx, _presigned(ctx, url, _assume(ctx, sts, control)), sslopt)
    ctx.on_cleanup(control_sock.close)
    control_sock.send(json.dumps({"action": _ROUTE}))
    reply = control_sock.recv()
    control_sock.close()
    assert json.loads(reply) == {"route": _ROUTE}, f"the twin caller's route answered {reply!r}"

    refused_sock, refused = _open(_presigned(ctx, url, _assume(ctx, sts, caller)), sslopt)
    if refused_sock is not None:
        ctx.on_cleanup(refused_sock.close)
    assert refused_sock is None and refused[0] == 403, (
        f"an upgrade by a caller not allowed $connect was answered {refused!r}"
    )
    # The refusal names the resource with the account id masked to its last four digits.
    resource = (
        f"arn:aws:execute-api:{ctx.region}:{'*' * 8}{ctx.account[-4:]}:{api_id}/{_STAGE}/$connect"
    )
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{caller_name}/ws-caller "
        f"is not authorized to perform: execute-api:Invoke on resource: {resource} "
        "because no identity-based policy allows the execute-api:Invoke action"
    )
    message = json.loads(refused[1]).get("message")
    assert message == expected, f"the 403 handshake said {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
