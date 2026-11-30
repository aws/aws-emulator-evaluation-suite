"""revoked-access-token-rejected-by-cognito-still-admitted-by-jwt-authorizer."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoked-access-token-rejected-by-cognito-still-admitted-by-jwt-authorizer"
GROUP = "jwt-authorizer"
SERVICES = ["apigatewayv2", "cognito-idp", "lambda"]

_HANDLER = '''
import json


def handler(event, context):
    claims = event["requestContext"]["authorizer"]["jwt"]["claims"]
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"sub": claims.get("sub"), "token_use": claims.get("token_use"),
                            "client_id": claims.get("client_id")}),
    }
'''


def _masked(value, *ids: str) -> str:
    """``value`` for a failure message, with ARNs and the given identifiers reduced to shapes."""
    text = re.sub(r"arn:[^\s'\"]+", "<arn>", str(value))
    for ident in ids:
        if ident:
            text = text.replace(ident, "<id>")
    return text


def _teardown(undo, *not_found: str):
    """A cleanup that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(token: str) -> dict:
    """The JWT's payload, decoded without verification (the target's own issuer and ids)."""
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _code_and_message(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) that ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _get(ctx, url: str, token: str | None) -> tuple[int, str]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    resp = requests.get(url, headers=headers, timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _get_until_served(ctx, url: str, token: str) -> dict:
    """GET until the handler answers: the new stage and invoke permission take effect eventually."""
    pause = 2.0
    status, text = 0, ""
    for _ in range(10):
        status, text = _get(ctx, url, token)
        if status == 200:
            return json.loads(text)
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    raise AssertionError(f"the stage never served the token holder: last answer {status} {text!r}")


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _build_function(ctx, iam, lam) -> str:
    role = ctx.unique_name("sim2real-xsvc-jwtfn-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("whoami.py", _HANDLER)
    name = ctx.unique_name("sim2real-xsvc-jwtfn-")
    pause = 2.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="whoami.handler", Code={"ZipFile": buf.getvalue()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """After RevokeToken, Cognito refuses the revoked access token, yet an HTTP API JWT authorizer,
    which checks only signature, issuer, audience and expiry, still admits it to the route.
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    agw = ctx.client("apigatewayv2")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-jwt-"), UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-xsvc-jwt-app", GenerateSecret=False,
        EnableTokenRevocation=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = ctx.unique_name("jane-doe-")
    password = f"Pw1!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    user_sub = next(a["Value"] for a in idp.admin_get_user(
        UserPoolId=pool_id, Username=username)["UserAttributes"] if a["Name"] == "sub")
    tokens = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    access = tokens["AccessToken"]

    fn_arn = _build_function(ctx, iam, lam)
    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-jwt-"), ProtocolType="HTTP",
                         Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_arn, StatementId="http-api-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )
    authorizer_id = agw.create_authorizer(
        ApiId=api_id, Name="pool-tokens", AuthorizerType="JWT",
        IdentitySource=["$request.header.Authorization"],
        JwtConfiguration={"Issuer": _claims(access)["iss"], "Audience": [client_id]},
    )["AuthorizerId"]
    integration_id = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
        PayloadFormatVersion="2.0",
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="GET /me", AuthorizationType="JWT",
                     AuthorizerId=authorizer_id, Target=f"integrations/{integration_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/me"

    before = _get_until_served(ctx, url, access)
    assert before == {"sub": user_sub, "token_use": "access", "client_id": client_id}, (
        f"the handler saw claims {_masked(before, user_sub, client_id)} for the signed-in user"
    )
    assert idp.get_user(AccessToken=access)["Username"] == username, "GetUser named another user"

    idp.revoke_token(Token=tokens["RefreshToken"], ClientId=client_id)
    refused = _code_and_message(lambda: idp.get_user(AccessToken=access))
    assert refused == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"GetUser with the revoked access token answered {refused!r}"
    )

    status, text = _get(ctx, url, access)
    assert status == 200, f"the JWT authorizer answered {status} {_masked(text, user_sub, client_id)} for the revoked token"
    assert json.loads(text) == before, (
        f"the revoked token reached the handler with claims {_masked(text, user_sub, client_id)}, "
        f"expected {_masked(before, user_sub, client_id)}"
    )

    status, text = _get(ctx, url, None)
    assert (status, json.loads(text)) == (401, {"message": "Unauthorized"}), (
        f"a request with no token answered {status} {text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
