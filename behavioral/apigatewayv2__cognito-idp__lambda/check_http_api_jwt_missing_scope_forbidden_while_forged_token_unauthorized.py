"""http-api-jwt-missing-scope-forbidden-while-forged-token-unauthorized."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-jwt-missing-scope-forbidden-while-forged-token-unauthorized"
GROUP = "auth"
SERVICES = ["apigatewayv2", "cognito-idp", "lambda"]

_HANDLER = """
def handler(event, context):
    return {"statusCode": 200, "headers": {"content-type": "text/plain"},
            "body": "route:" + event["routeKey"]}
"""

_HELD = "aws.cognito.signin.user.admin"
_FORBIDDEN = (403, '{"message":"Forbidden"}')
_UNAUTHORIZED = (401, '{"message":"Unauthorized"}')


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


def _backend(ctx):
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name("sim2real-scoperole-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="logs"),
                             "NoSuchEntity"))
    name = ctx.unique_name("sim2real-scopefn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    for attempt in range(15):  # a new role is assumable by Lambda only after IAM propagates it
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=arn, Handler="index.handler",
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


def _access_token(ctx, idp):
    """A user pool, an app client and a confirmed user; returns (pool id, client id, access token)."""
    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-scopepool-"),
                                   UserPoolTags={"sim2real": CHECK})["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="scopes", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "scope-user"
    password = "Aa1!" + secrets.token_urlsafe(18)
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password,
                                Permanent=True)
    tokens = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]
    return pool_id, client_id, tokens["AccessToken"]


def _forged(token):
    """The token with one character of its signature segment changed."""
    head, payload, sig = token.split(".")
    swap = "A" if sig[10] != "A" else "B"
    return ".".join([head, payload, sig[:10] + swap + sig[11:]])


def _get(ctx, url, token):
    r = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=20,
                     verify=ctx.http_verify)
    return r.status_code, r.text


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On JWT-authorized routes one valid Cognito access token is admitted where it holds the
    required scope and refused 403 Forbidden where it lacks it, while the same token with an
    altered signature is refused 401 Unauthorized even on the route whose scope it holds.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-jwt-authorizer.html
    """
    idp, agw, lam = ctx.client("cognito-idp"), ctx.client("apigatewayv2"), ctx.client("lambda")
    fn_name, fn_arn = _backend(ctx)
    pool_id, client_id, token = _access_token(ctx, idp)

    api = agw.create_api(Name=ctx.unique_name("sim2real-scopeapi-"), ProtocolType="HTTP",
                         Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    authorizer = agw.create_authorizer(
        ApiId=api_id, Name="pool", AuthorizerType="JWT",
        IdentitySource=["$request.header.Authorization"],
        JwtConfiguration={"Audience": [client_id],
                          "Issuer": f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"},
    )["AuthorizerId"]
    backend = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                     IntegrationUri=fn_arn, PayloadFormatVersion="2.0")["IntegrationId"]
    for route, scope in (("GET /held", _HELD), ("GET /unheld", "reports/read")):
        agw.create_route(ApiId=api_id, RouteKey=route, Target=f"integrations/{backend}",
                         AuthorizationType="JWT", AuthorizerId=authorizer,
                         AuthorizationScopes=[scope])
    lam.add_permission(FunctionName=fn_name, StatementId="api-invoke",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = ctx.stage_url(api["ApiEndpoint"], "$default")

    deadline = time.monotonic() + 180
    while True:
        held = _get(ctx, f"{url}/held", token)
        if held[0] == 200:
            break
        assert time.monotonic() < deadline, f"the held-scope route never served; last {held!r}"
        time.sleep(2)
    assert held == (200, "route:GET /held"), f"the held-scope route answered {held!r}"

    unheld = _get(ctx, f"{url}/unheld", token)
    assert unheld == _FORBIDDEN, f"the route requiring an unheld scope answered {unheld!r}"
    forged = _get(ctx, f"{url}/held", _forged(token))
    assert forged == _UNAUTHORIZED, f"an altered-signature token answered {forged!r}"
    forged_unheld = _get(ctx, f"{url}/unheld", _forged(token))
    assert forged_unheld == _UNAUTHORIZED, (
        f"an altered-signature token on the unheld-scope route answered {forged_unheld!r}"
    )
    again = _get(ctx, f"{url}/held", token)
    assert again == (200, "route:GET /held"), f"the valid token after the refusals answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
