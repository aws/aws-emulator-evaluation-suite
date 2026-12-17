"""websocket-authorizer-event-has-no-path-parameters-and-a-connect-below-the-stage-rejected."""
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

CHECK = "websocket-authorizer-event-has-no-path-parameters-and-a-connect-below-the-stage-rejected"
GROUP = "websocket-authorizer"
SERVICES = ["apigatewayv2", "lambda"]

_TAG = {"sim2real": "ws-authorizer-path"}
_STAGE = "fixed"

# As the $connect authorizer the function reports whether its event named path parameters and
# which top-level members it carried; as the "inspect" route it returns that context.
_SOURCE = '''
import json


def handler(event, context):
    rc = event.get("requestContext") or {}
    if event.get("type") == "REQUEST":
        return {
            "principalId": "path-probe",
            "policyDocument": {"Version": "2012-10-17", "Statement": [{
                "Action": "execute-api:Invoke", "Effect": "Allow",
                "Resource": event["methodArn"]}]},
            "context": {"pathParameters": "named" if "pathParameters" in event else "absent",
                        "members": ",".join(sorted(event))},
        }
    if rc.get("eventType") == "MESSAGE":
        return {"statusCode": 200, "body": json.dumps(rc.get("authorizer"))}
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
    name = ctx.unique_name("sim2real-xsvc-wspath-")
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


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WebSocket API's path is fixed: its REQUEST authorizer event carries no pathParameters, and
    a handshake on a path below the stage is refused while the stage path itself connects.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-lambda-auth.html
    """
    v2, lam = ctx.client("apigatewayv2"), ctx.client("lambda")
    fn_arn = _function(ctx)
    api = v2.create_api(Name=ctx.unique_name("sim2real-xsvc-wspath-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="ws-api-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    authorizer = v2.create_authorizer(
        ApiId=api_id, Name="path-probe", AuthorizerType="REQUEST", AuthorizerUri=uri,
        IdentitySource=["route.request.querystring.who"],
    )["AuthorizerId"]
    integ = v2.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                  IntegrationUri=fn_arn)["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="$connect", Target=f"integrations/{integ}",
                    AuthorizationType="CUSTOM", AuthorizerId=authorizer)
    inspect = v2.create_route(ApiId=api_id, RouteKey="inspect", Target=f"integrations/{integ}",
                              RouteResponseSelectionExpression="$default")
    v2.create_route_response(ApiId=api_id, RouteId=inspect["RouteId"],
                             RouteResponseKey="$default")
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    v2.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=deployment, Tags=_TAG)
    _until(lambda: v2.get_deployment(ApiId=api_id, DeploymentId=deployment)["DeploymentStatus"],
           lambda s: s != "PENDING", budget_s=60, what="deployment leaving PENDING")
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    who = uuid.uuid4().hex[:12]

    # The positive control: the stage path itself connects and the authorizer runs.
    sock = _connect(ctx, f"{url}?who={who}", [])
    try:
        sock.send(json.dumps({"action": "inspect"}))
        carried = json.loads(sock.recv())
    finally:
        sock.close()
    assert carried.get("pathParameters") == "absent", (
        f"the authorizer event named pathParameters: {carried!r}")
    members = set(str(carried.get("members", "")).split(","))
    want = {"headers", "methodArn", "multiValueHeaders", "multiValueQueryStringParameters",
            "queryStringParameters", "requestContext", "stageVariables", "type"}
    assert "pathParameters" not in members and want <= members, (
        f"the authorizer event's members were {sorted(members)!r}, want {sorted(want)!r} "
        "and no pathParameters")

    # The same handshake one segment below the stage has no route to match.
    try:
        stray = websocket.create_connection(f"{url}/below?who={who}", timeout=30,
                                            sslopt=_tls(ctx.http_verify))
    except websocket.WebSocketBadStatusException as exc:
        body = json.loads(exc.resp_body or b"{}")
        body.pop("requestId", None)
        refusal = (exc.status_code, body)
    else:
        stray.close()
        raise AssertionError("a handshake on a path below the stage was upgraded")
    want_refusal = (403, {"message": "Forbidden", "connectionId": ""})
    assert refusal == want_refusal, (
        f"the handshake below the stage answered {refusal!r}, want {want_refusal!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
