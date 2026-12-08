"""http-api-lambda-authorizer-invokes-through-its-credentials-role-only-when-trusted."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-lambda-authorizer-invokes-through-its-credentials-role-only-when-trusted"
GROUP = "authorizers"
SERVICES = ["apigatewayv2", "iam", "lambda"]

# One function is both authorizer (simple response) and backend (proxy event).
_HANDLER = """
def handler(event, context):
    if event.get("type") == "REQUEST":
        return {"isAuthorized": True}
    return {"statusCode": 200, "headers": {"content-type": "text/plain"}, "body": "admitted"}
"""

_SERVER_ERROR = (500, '{"message":"Internal Server Error"}')


def _teardown(undo, *not_found):
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return _run


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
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


def _role(ctx, iam, label, service, statements):
    """A role trusted by ``service`` with one inline policy; both torn down in order."""
    name = ctx.unique_name(f"sim2real-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": service}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _function(ctx, iam, lam):
    role_arn = _role(ctx, iam, "credfnrole", "lambda.amazonaws.com", [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}])
    name = ctx.unique_name("sim2real-credfn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    for attempt in range(15):  # a new role is assumable by Lambda only after IAM propagates it
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 14:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name, fn_arn


def _get(ctx, url):
    r = requests.get(url, headers={"x-caller": "probe"}, timeout=20, verify=ctx.http_verify)
    return r.status_code, r.text


def _settled(ctx, url, want, runs=3, budget_s=240):
    """Poll until ``runs`` consecutive calls answer ``want``: a new role reaches the gateway only
    after IAM propagates it. RAISES with the last answer."""
    deadline = time.monotonic() + budget_s
    streak, last = 0, None
    while streak < runs:
        last = _get(ctx, url)
        streak = streak + 1 if last == want else 0
        if streak < runs:
            if time.monotonic() > deadline:
                raise AssertionError(f"never {runs} x {want!r}; last {last!r}")
            time.sleep(1 if streak else 2)
    return last


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An HTTP API Lambda authorizer whose AuthorizerCredentialsArn role trusts API Gateway invokes
    the function with no resource-policy grant and admits the call; the same authorizer through a
    role API Gateway cannot assume answers 500, and the unauthorized twin route keeps serving.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-lambda-authorizer.html
    """
    iam, lam, agw = ctx.client("iam"), ctx.client("lambda"), ctx.client("apigatewayv2")
    fn_name, fn_arn = _function(ctx, iam, lam)
    invoke = [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]
    trusted = _role(ctx, iam, "credok", "apigateway.amazonaws.com", invoke)
    untrusted = _role(ctx, iam, "credbad", "lambda.amazonaws.com", invoke)

    api = agw.create_api(Name=ctx.unique_name("sim2real-credapi-"), ProtocolType="HTTP",
                         Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    authorizers = {}
    for label, role_arn in (("trusted", trusted), ("untrusted", untrusted)):
        authorizers[label] = agw.create_authorizer(
            ApiId=api_id, Name=label, AuthorizerType="REQUEST", AuthorizerUri=uri,
            AuthorizerCredentialsArn=role_arn, AuthorizerPayloadFormatVersion="2.0",
            EnableSimpleResponses=True, IdentitySource=["$request.header.x-caller"],
            AuthorizerResultTtlInSeconds=0,
        )["AuthorizerId"]
    backend = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                     IntegrationUri=fn_arn, PayloadFormatVersion="2.0")["IntegrationId"]
    for label in ("trusted", "untrusted"):
        agw.create_route(ApiId=api_id, RouteKey=f"GET /{label}", Target=f"integrations/{backend}",
                         AuthorizationType="CUSTOM", AuthorizerId=authorizers[label])
    agw.create_route(ApiId=api_id, RouteKey="GET /open", Target=f"integrations/{backend}")
    # The only grant on the function covers routes, never the authorizers' source ARN.
    lam.add_permission(FunctionName=fn_name, StatementId="routes-only",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/*")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = ctx.stage_url(api["ApiEndpoint"], "$default")

    assert _settled(ctx, f"{url}/open", (200, "admitted")) == (200, "admitted")
    ok = _settled(ctx, f"{url}/trusted", (200, "admitted"))
    assert ok == (200, "admitted"), f"the trusted-role authorizer route answered {ok!r}"
    bad = _settled(ctx, f"{url}/untrusted", _SERVER_ERROR)
    assert bad == _SERVER_ERROR, f"the untrusted-role authorizer route answered {bad!r}"
    stored = agw.get_authorizer(ApiId=api_id, AuthorizerId=authorizers["trusted"])
    assert stored["AuthorizerCredentialsArn"] == trusted, "GetAuthorizer lost the credentials role"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
