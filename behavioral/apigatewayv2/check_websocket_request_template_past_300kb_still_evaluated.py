"""websocket-request-template-past-300kb-still-evaluated."""
from __future__ import annotations

import importlib.util
import io
import json
import socket
import time
import zipfile

from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError
from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "websocket-request-template-past-300kb-still-evaluated"
GROUP = "integration-templates"
SERVICES = ["apigatewayv2"]

_STAGE = "tpl"
_OVERSIZE = 300 * 1024 + 1
_TAIL = '{"statusCode": 200}'
_ACCEPT = "def handler(event, context):\n    return {'statusCode': 200}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _acceptor(ctx) -> str:
    """A Lambda function that accepts every $connect; returns its ARN."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    name = ctx.unique_name("sim2real-wsbigtpl-")
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _ACCEPT)
    last = None
    for attempt in range(10):
        try:
            fn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last = exc
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError(f"Lambda never accepted the new role: {last!r}")
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 50}
    )
    return fn["FunctionArn"]


def _padded(size: int) -> str:
    """A template of exactly ``size`` characters: VTL comment lines, then the status line last."""
    body = []
    room = size - len(_TAIL)
    while room > 0:
        line = ("## " + "v" * 76)[: room - 1] + "\n"
        body.append(line)
        room -= len(line)
    text = "".join(body) + _TAIL
    assert len(text) == size, f"built a template of {len(text)} characters, wanted {size}"
    return text


def _mock_route(gw, api_id: str, key: str, template: str, marker: str) -> str:
    """A MOCK route ``key`` whose request template is ``template``; returns the integration id."""
    integ = gw.create_integration(
        ApiId=api_id,
        IntegrationType="MOCK",
        RequestTemplates={"$default": template},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"]
    gw.create_integration_response(
        ApiId=api_id,
        IntegrationId=integ,
        IntegrationResponseKey="$default",
        ResponseTemplates={"$default": '{"route": "$context.routeKey", "marker": "' + marker + '"}'},
        TemplateSelectionExpression="\\$default",
    )
    route = gw.create_route(
        ApiId=api_id,
        RouteKey=key,
        Target=f"integrations/{integ}",
        RouteResponseSelectionExpression="$default",
    )["RouteId"]
    gw.create_route_response(ApiId=api_id, RouteId=route, RouteResponseKey="$default")
    return integ


def _signed_url(ctx, url: str) -> str:
    """``url`` carrying an execute-api SigV4 query-string signature."""
    scheme, rest = url.split("://", 1)
    http_scheme = "https" if scheme == "wss" else "http"
    req = AWSRequest(method="GET", url=f"{http_scheme}://{rest}")
    creds = ctx.client("apigatewayv2")._request_signer._credentials
    SigV4QueryAuth(creds, "execute-api", ctx.region, expires=300).add_auth(req)
    return f"{scheme}://{req.url.split('://', 1)[1]}"


def _connect(ctx, url: str):
    """Open the signed socket, retrying while the new stage's name or IAM route settles."""
    import websocket  # optional: run() requires it before any call reaches here

    sslopt = {"ca_certs": ctx.http_verify} if isinstance(ctx.http_verify, str) else {}
    last = None
    for attempt in range(10):
        try:
            return websocket.create_connection(_signed_url(ctx, url), timeout=20, sslopt=sslopt)
        except websocket.WebSocketBadStatusException as exc:
            if exc.status_code != 403:
                raise
            last = exc
        except (socket.gaierror, ConnectionError) as exc:
            last = exc
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"the signed WebSocket handshake never opened: {last!r}")


def _ask(conn, action: str) -> dict:
    conn.send(json.dumps({"action": action}))
    raw = conn.recv()
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise AssertionError(f"route {action!r} answered a non-JSON frame: {raw[:300]!r}") from exc


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A WebSocket request template longer than 300 KB is stored intact, deploys, and is evaluated
    to its last line: its route answers a frame exactly as a twin route with a small template does.
    """
    # websocket-client is optional on a runner; its absence is a runner defect, not a finding.
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    gw = ctx.client("apigatewayv2")
    marker = ctx.unique_name("m")
    fn_arn = _acceptor(ctx)
    api = gw.create_api(
        Name=ctx.unique_name("sim2real-wsbigtpl-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))

    connect_integ = gw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn
    )["IntegrationId"]
    partition = fn_arn.split(":")[1]
    ctx.client("lambda").add_permission(
        FunctionName=fn_arn,
        StatementId="ws-connect",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/$connect",
    )
    gw.create_route(
        ApiId=api_id,
        RouteKey="$connect",
        Target=f"integrations/{connect_integ}",
        AuthorizationType="AWS_IAM",
    )

    big = _padded(_OVERSIZE)
    big_integ = _mock_route(gw, api_id, "big", big, marker)
    _mock_route(gw, api_id, "small", _TAIL, marker)

    stored = gw.get_integration(ApiId=api_id, IntegrationId=big_integ)["RequestTemplates"]
    kept = stored.get("$default", "")
    assert kept == big, (
        f"GetIntegration returned a {len(kept)}-character template, expected the "
        f"{_OVERSIZE}-character one sent (equal: {kept == big})"
    )

    gw.create_stage(ApiId=api_id, StageName=_STAGE, Tags={"sim2real": CHECK})
    dep = gw.create_deployment(ApiId=api_id, StageName=_STAGE)
    status = dep["DeploymentStatus"]
    for _ in range(20):
        if status != "PENDING":
            break
        time.sleep(1)
        status = gw.get_deployment(ApiId=api_id, DeploymentId=dep["DeploymentId"])[
            "DeploymentStatus"
        ]
    assert status == "DEPLOYED", (
        f"the deployment carrying the {_OVERSIZE}-character template ended {status!r}: "
        f"{dep.get('DeploymentStatusMessage')!r}"
    )

    conn = _connect(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    try:
        small_reply = _ask(conn, "small")
        big_reply = _ask(conn, "big")
    finally:
        conn.close()
    assert small_reply == {"route": "small", "marker": marker}, (
        f"the small-template route answered {small_reply!r}, expected route 'small' and the marker"
    )
    assert big_reply == {"route": "big", "marker": marker}, (
        f"the {_OVERSIZE}-character template's route answered {big_reply!r}, expected route 'big' "
        "and the marker, as its small-template twin did"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
