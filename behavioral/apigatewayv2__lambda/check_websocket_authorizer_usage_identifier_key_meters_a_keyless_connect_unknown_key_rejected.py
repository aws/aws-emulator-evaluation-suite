"""websocket-authorizer-usage-identifier-key-meters-a-keyless-connect-unknown-key-rejected."""
from __future__ import annotations

import io
import json
import ssl
import time
import zipfile

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-authorizer-usage-identifier-key-meters-a-keyless-connect-unknown-key-rejected"
GROUP = "websocket"
SERVICES = ["apigatewayv2", "apigateway", "lambda"]

_STAGE = "metered"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
_UNKNOWN_KEY = "unissued-key-value-0123456789abcdef"

# The authorizer names the API key a caller is metered under; the route echoes the principal.
_FUNCTION = '''
import json
import os


def handler(event, context):
    if event.get("type") == "REQUEST":
        who = event["queryStringParameters"]["who"]
        key = os.environ["ISSUED_KEY"] if who == "member" else os.environ["UNKNOWN_KEY"]
        return {"principalId": who, "usageIdentifierKey": key,
                "policyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Action": "execute-api:Invoke", "Effect": "Allow",
                    "Resource": event["methodArn"]}]}}
    rc = event.get("requestContext") or {}
    if rc.get("eventType") == "MESSAGE":
        return {"statusCode": 200,
                "body": json.dumps({"who": (rc.get("authorizer") or {}).get("principalId")})}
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


def _function(ctx, env: dict) -> str:
    """A function the check owns; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-wsusage-")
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
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags=_TAGS,
                Environment={"Variables": env})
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


def _handshake_status(ctx, url: str):
    """The HTTP status of one handshake: 101 when upgraded, else the refusal's status."""
    try:
        ws = websocket.create_connection(url, timeout=30, sslopt=_sslopt(ctx.http_verify))
    except websocket.WebSocketBadStatusException as exc:
        return exc.status_code
    ws.close()
    return 101


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With the API key taken from the authorizer, a $connect that needs a key is admitted with no
    x-api-key header when the authorizer names an issued key, and refused 403 for an unknown one.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-lambda-auth.html
    """
    v1 = ctx.client("apigateway")
    v2 = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    issued = ctx.unique_name("sim2real-behav-wsusage-key-")
    key_id = v1.create_api_key(name=issued, value=issued, enabled=True, tags=_TAGS)["id"]
    ctx.on_cleanup(_teardown(lambda: v1.delete_api_key(apiKey=key_id), "NotFoundException"))
    fn_arn = _function(ctx, {"ISSUED_KEY": issued, "UNKNOWN_KEY": _UNKNOWN_KEY})
    api = v2.create_api(Name=ctx.unique_name("sim2real-behav-wsusage-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action",
                        ApiKeySelectionExpression="$context.authorizer.usageIdentifierKey",
                        Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="ws-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    authz = v2.create_authorizer(ApiId=api_id, Name="metering", AuthorizerType="REQUEST",
                                 AuthorizerUri=uri,
                                 IdentitySource=["route.request.querystring.who"])["AuthorizerId"]
    integ = v2.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                  IntegrationUri=fn_arn)["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="$connect", Target=f"integrations/{integ}",
                    AuthorizationType="CUSTOM", AuthorizerId=authz, ApiKeyRequired=True)
    me = v2.create_route(ApiId=api_id, RouteKey="me", Target=f"integrations/{integ}",
                         RouteResponseSelectionExpression="$default")
    v2.create_route_response(ApiId=api_id, RouteId=me["RouteId"], RouteResponseKey="$default")
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    v2.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=deployment, Tags=_TAGS)
    _wait(lambda: v2.get_deployment(ApiId=api_id, DeploymentId=deployment)["DeploymentStatus"],
          lambda s: s != "PENDING", timeout_s=60, what="deployment leaves PENDING")
    plan_id = v1.create_usage_plan(name=ctx.unique_name("sim2real-behav-wsusage-"),
                                   apiStages=[{"apiId": api_id, "stage": _STAGE}],
                                   tags=_TAGS)["id"]

    def drop_plan() -> None:
        # A usage plan is deleted only once no API stage is attached to it.
        v1.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}])
        v1.delete_usage_plan(usagePlanId=plan_id)

    ctx.on_cleanup(_teardown(drop_plan, "NotFoundException"))
    v1.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    ctx.on_cleanup(_teardown(lambda: v1.delete_usage_plan_key(usagePlanId=plan_id, keyId=key_id),
                             "NotFoundException"))
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)

    # Keys attached to a new usage plan reach every gateway node in time: wait until the issued key
    # is admitted on three handshakes in a row before the unknown key is tried.
    streak = 0
    deadline = time.monotonic() + 180
    while streak < 3:
        status = _handshake_status(ctx, f"{url}?who=member")
        streak = streak + 1 if status == 101 else 0
        if streak < 3:
            assert time.monotonic() < deadline, f"the issued key was not admitted steadily; last {status!r}"
            time.sleep(2)

    ws = _open(ctx, f"{url}?who=member")
    ctx.on_cleanup(ws.close)
    ws.settimeout(30)
    ws.send(json.dumps({"action": "me"}))
    reply = json.loads(ws.recv())
    assert reply == {"who": "member"}, f"the metered connection answered {reply!r}"

    refused = _handshake_status(ctx, f"{url}?who=stranger")
    assert refused == 403, f"a connect metered under an unknown key got {refused!r}, expected 403"
    again = _handshake_status(ctx, f"{url}?who=member")
    assert again == 101, f"a connect under the issued key after the refusal got {again!r}, expected 101"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
