"""websocket-request-authorizer-event-carries-headers-query-stage-variables-and-context."""
from __future__ import annotations

import io
import json
import ssl
import time
import uuid
import zipfile

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-request-authorizer-event-carries-headers-query-stage-variables-and-context"
GROUP = "websocket-authorizer"
SERVICES = ["apigatewayv2", "lambda"]

_TAG = {"sim2real": "ws-authorizer-event"}
_STAGE = "probe"

# As the $connect authorizer the function copies what its event carried into the authorizer
# context; as the "inspect" route it returns that context and its own connection id.
_SOURCE = '''
import json


def handler(event, context):
    rc = event.get("requestContext") or {}
    if event.get("type") == "REQUEST":
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        query = event.get("queryStringParameters") or {}
        stage_vars = event.get("stageVariables") or {}
        resource = event["methodArn"].split(":")[5].split("/")
        carried = {
            "header": headers.get("x-probe-token", ""),
            "query": query.get("who", ""),
            "stageVariable": stage_vars.get("tint", ""),
            "routeKey": rc.get("routeKey", ""),
            "eventType": rc.get("eventType", ""),
            "stage": rc.get("stage", ""),
            "apiId": rc.get("apiId", ""),
            "connectionId": rc.get("connectionId", ""),
            "arnApi": resource[0],
            "arnPath": "/".join(resource[1:]),
        }
        return {
            "principalId": "event-probe",
            "policyDocument": {"Version": "2012-10-17", "Statement": [{
                "Action": "execute-api:Invoke", "Effect": "Allow",
                "Resource": event["methodArn"]}]},
            "context": carried,
        }
    if rc.get("eventType") == "MESSAGE":
        return {"statusCode": 200, "body": json.dumps(
            {"authorizer": rc.get("authorizer"), "connectionId": rc.get("connectionId")})}
    return {"statusCode": 200}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _until(read, ok, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Repeat ``read()`` until ``ok(value)``; raise naming the last value past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last {value!r}")
        time.sleep(pause_s)


def _tls(verify) -> dict:
    """websocket-client TLS options matching ``ctx.http_verify``."""
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"cert_reqs": ssl.CERT_REQUIRED, "ca_certs": verify}
    return {"cert_reqs": ssl.CERT_REQUIRED}


def _connect(ctx, url: str, header: list):
    """Open a socket on ``url``; a refused handshake is retried, bounded, while the stage settles."""
    last = None
    for attempt in range(10):
        try:
            return websocket.create_connection(url, header=header, timeout=30,
                                               sslopt=_tls(ctx.http_verify))
        except (websocket.WebSocketBadStatusException, OSError) as exc:
            last = exc
            time.sleep(min(1 + attempt, 6))
    raise AssertionError(f"the $connect handshake never succeeded: {last!r}")


def _function(ctx) -> str:
    """Create the check's own function and execution role; return the function ARN."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-wsevent-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    write_logs = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="write-logs",
                        PolicyDocument=json.dumps(write_logs))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-logs"), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("main.py", _SOURCE)

    def create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, Tags=_TAG)
        except ClientError as exc:
            # A fresh execution role is not assumable at once (IAM propagation).
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    arn = _until(create, lambda r: r is not None, budget_s=120,
                 what="CreateFunction accepting the new role")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s == "Active", budget_s=120, what="function Active")
    return arn


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WebSocket REQUEST authorizer's event carries the client's headers and query string, the
    stage's variables and a requestContext naming $connect and the connection the routes later see.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-lambda-auth.html
    """
    v2, lam = ctx.client("apigatewayv2"), ctx.client("lambda")
    fn_arn = _function(ctx)
    api = v2.create_api(Name=ctx.unique_name("sim2real-xsvc-wsevent-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="ws-api-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    authorizer = v2.create_authorizer(
        ApiId=api_id, Name="event-probe", AuthorizerType="REQUEST", AuthorizerUri=uri,
        IdentitySource=["route.request.header.X-Probe-Token", "route.request.querystring.who"],
    )["AuthorizerId"]
    integ = v2.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                  IntegrationUri=fn_arn)["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="$connect", Target=f"integrations/{integ}",
                    AuthorizationType="CUSTOM", AuthorizerId=authorizer)
    inspect = v2.create_route(ApiId=api_id, RouteKey="inspect", Target=f"integrations/{integ}",
                              RouteResponseSelectionExpression="$default")
    v2.create_route_response(ApiId=api_id, RouteId=inspect["RouteId"],
                             RouteResponseKey="$default")
    tint, token, who = uuid.uuid4().hex, uuid.uuid4().hex, uuid.uuid4().hex[:12]
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    v2.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=deployment,
                    StageVariables={"tint": tint}, Tags=_TAG)
    _until(lambda: v2.get_deployment(ApiId=api_id, DeploymentId=deployment)["DeploymentStatus"],
           lambda s: s != "PENDING", budget_s=60, what="deployment leaving PENDING")
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    sock = _connect(ctx, f"{url}?who={who}", [f"X-Probe-Token: {token}"])
    try:
        sock.send(json.dumps({"action": "inspect"}))
        reply = json.loads(sock.recv())
    finally:
        sock.close()

    carried = reply.get("authorizer") or {}
    want = {"header": token, "query": who, "stageVariable": tint, "routeKey": "$connect",
            "eventType": "CONNECT", "stage": _STAGE, "apiId": api_id, "arnApi": api_id,
            "arnPath": f"{_STAGE}/$connect"}
    got = {k: carried.get(k) for k in want}
    assert got == want, f"the authorizer event carried {got!r}, want {want!r}"
    assert carried.get("principalId") == "event-probe", (
        f"the route saw principalId {carried.get('principalId')!r}, want 'event-probe'")
    conn = reply.get("connectionId")
    assert isinstance(conn, str) and conn and carried.get("connectionId") == conn, (
        f"the authorizer saw connection {carried.get('connectionId')!r}, the route saw {conn!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
