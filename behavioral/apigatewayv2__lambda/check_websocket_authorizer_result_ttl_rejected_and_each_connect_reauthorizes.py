"""websocket-authorizer-result-ttl-rejected-and-each-connect-reauthorizes."""
from __future__ import annotations

import io
import json
import ssl
import time
import zipfile

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-authorizer-result-ttl-rejected-and-each-connect-reauthorizes"
GROUP = "websocket"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "gate"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}

# One function: as the authorizer it mints a fresh nonce per call; as the route it echoes it back.
_FUNCTION = '''
import json
import uuid


def handler(event, context):
    if event.get("type") == "REQUEST":
        return {"principalId": event["queryStringParameters"]["who"],
                "policyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Action": "execute-api:Invoke", "Effect": "Allow",
                    "Resource": event["methodArn"]}]},
                "context": {"nonce": uuid.uuid4().hex}}
    rc = event.get("requestContext") or {}
    if rc.get("eventType") == "MESSAGE":
        auth = rc.get("authorizer") or {}
        return {"statusCode": 200,
                "body": json.dumps({"nonce": auth.get("nonce"), "who": auth.get("principalId")})}
    return {"statusCode": 200}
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


def _function(ctx) -> str:
    """A function the check owns; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-wsauthttl-")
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
        zf.writestr("index.py", _FUNCTION)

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

    arn = _wait(create, lambda r: r is not None, timeout_s=120, interval_s=5,
                what="create_function once the role is assumable")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait(lambda: lam.get_function_configuration(FunctionName=name)["State"],
          lambda s: s == "Active", timeout_s=120, what="function Active")
    return arn


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("CreateAuthorizer with a result TTL on a WebSocket API succeeded")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WebSocket REQUEST authorizer with a result TTL is refused at create, and without one every
    $connect with the same identity source value runs the authorizer again (no cached result).
    The model scopes result TTLs to HTTP API authorizers; a WebSocket one has no result cache.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-lambda-auth.html
    """
    v2 = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    fn_arn = _function(ctx)
    api = v2.create_api(Name=ctx.unique_name("sim2real-behav-wsauthttl-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="ws-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    spec = {"ApiId": api_id, "AuthorizerType": "REQUEST", "AuthorizerUri": uri,
            "IdentitySource": ["route.request.querystring.who"]}

    got = _refusal(lambda: v2.create_authorizer(Name="cached", AuthorizerResultTtlInSeconds=300, **spec))
    want = ("BadRequestException",
            "AuthorizerResultTtlInSeconds cannot be set for WEBSOCKET protocol Apis.")
    assert got == want, f"CreateAuthorizer with a 300 s TTL answered {got!r}, expected {want!r}"
    names = [a["Name"] for a in v2.get_authorizers(ApiId=api_id)["Items"]]
    assert names == [], f"the refused authorizer was stored anyway: {names!r}"

    authz = v2.create_authorizer(Name="uncached", **spec)["AuthorizerId"]
    integ = v2.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                  IntegrationUri=fn_arn)["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="$connect", Target=f"integrations/{integ}",
                    AuthorizationType="CUSTOM", AuthorizerId=authz)
    me = v2.create_route(ApiId=api_id, RouteKey="me", Target=f"integrations/{integ}",
                         RouteResponseSelectionExpression="$default")
    v2.create_route_response(ApiId=api_id, RouteId=me["RouteId"], RouteResponseKey="$default")
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    v2.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=deployment, Tags=_TAGS)
    _wait(lambda: v2.get_deployment(ApiId=api_id, DeploymentId=deployment)["DeploymentStatus"],
          lambda s: s != "PENDING", timeout_s=60, what="deployment leaves PENDING")
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    def nonce_of(who: str) -> dict:
        ws = _open(ctx, f"{url}?who={who}")
        try:
            ws.settimeout(30)
            ws.send(json.dumps({"action": "me"}))
            return json.loads(ws.recv())
        finally:
            ws.close()

    first, second = nonce_of("ana"), nonce_of("ana")
    assert first["who"] == second["who"] == "ana", f"principal ids {first!r} {second!r}"
    assert first["nonce"] != second["nonce"], (
        f"two connects with the same identity source value shared one authorizer result: {first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
