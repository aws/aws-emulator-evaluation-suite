"""websocket-integration-response-chosen-by-the-lambda-error-message."""
from __future__ import annotations

import io
import json
import ssl
import time
import zipfile

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-integration-response-chosen-by-the-lambda-error-message"
GROUP = "websocket"
SERVICES = ["apigatewayv2", "lambda"]

_STAGE = "lookup"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}

# A non-proxy backend: it returns a plain result, or raises with a message naming the failure.
_FUNCTION = '''
def handler(event, context):
    item = event.get("item")
    if item == "ghost":
        raise LookupError("Missing item " + item)
    if item == "crash":
        raise RuntimeError("Backend broke on " + item)
    return {"found": item}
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
    name = ctx.unique_name("sim2real-behav-wsirsel-")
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


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On a non-proxy Lambda route, an error whose message matches an integration response key's
    regex gets that response's template; a success and an unmatched error take the $default one.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-websocket-api-integration-responses.html
    """
    v2 = ctx.client("apigatewayv2")
    lam = ctx.client("lambda")
    fn_arn = _function(ctx)
    api = v2.create_api(Name=ctx.unique_name("sim2real-behav-wsirsel-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="ws-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    integ = v2.create_integration(
        ApiId=api_id, IntegrationType="AWS", IntegrationMethod="POST",
        IntegrationUri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                        f"{fn_arn}/invocations"),
        TemplateSelectionExpression="\\$default",
        RequestTemplates={"$default": "$input.json('$')"},
    )["IntegrationId"]
    v2.create_integration_response(
        ApiId=api_id, IntegrationId=integ, IntegrationResponseKey="/Missing item .*/",
        TemplateSelectionExpression="\\$default",
        ResponseTemplates={"$default": '{"outcome": "missing", "detail": "$input.path(\'$.errorMessage\')"}'})
    v2.create_integration_response(ApiId=api_id, IntegrationId=integ,
                                   IntegrationResponseKey="$default")
    route = v2.create_route(ApiId=api_id, RouteKey="find", Target=f"integrations/{integ}",
                            RouteResponseSelectionExpression="$default")
    v2.create_route_response(ApiId=api_id, RouteId=route["RouteId"], RouteResponseKey="$default")
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    v2.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=deployment, Tags=_TAGS)
    _wait(lambda: v2.get_deployment(ApiId=api_id, DeploymentId=deployment)["DeploymentStatus"],
          lambda s: s != "PENDING", timeout_s=60, what="deployment leaves PENDING")

    ws = _open(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    ctx.on_cleanup(ws.close)
    ws.settimeout(30)

    def ask(item: str):
        ws.send(json.dumps({"action": "find", "item": item}))
        raw = ws.recv()
        try:
            return json.loads(raw)
        except ValueError:
            return raw

    found = ask("lamp")
    assert found == {"found": "lamp"}, f"a successful lookup answered {found!r}"
    missing = ask("ghost")
    assert missing == {"outcome": "missing", "detail": "Missing item ghost"}, (
        f"an error matching /Missing item .*/ answered {missing!r}; expected the matched template"
    )
    broken = ask("crash")
    # The $default integration response passes the function's error document through unchanged.
    assert isinstance(broken, dict) and sorted(broken) == [
        "errorMessage", "errorType", "requestId", "stackTrace"], f"an unmatched error answered {broken!r}"
    assert (broken["errorMessage"], broken["errorType"]) == ("Backend broke on crash", "RuntimeError"), (
        f"an unmatched error answered {broken!r}"
    )
    assert ask("lamp") == found, "the success path changed after the two errors"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
