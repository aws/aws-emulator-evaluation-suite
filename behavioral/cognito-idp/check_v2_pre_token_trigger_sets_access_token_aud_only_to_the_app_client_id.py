"""v2-pre-token-trigger-sets-access-token-aud-only-to-the-app-client-id."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "v2-pre-token-trigger-sets-access-token-aud-only-to-the-app-client-id"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp"]

_PASSWORD = "Audience-Pw6!xyz"

_HANDLER = r'''
def handler(event, context):
    kind = event["userName"].split("-")[0]
    audience = event["callerContext"]["clientId"] if kind == "own" else "another-audience-value"
    event["response"] = {"claimsAndScopeOverrideDetails": {"accessTokenGeneration": {
        "claimsToAddOrOverride": {"aud": audience, "hue": "red"}}}}
    return event
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, attempts: int = 10) -> None:
    """Delete ``name`` until several consecutive reads find it absent; raise if it keeps returning."""
    absent = 0
    for _ in range(attempts):
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
            if absent >= reads:
                return
        time.sleep(2)
    raise RuntimeError(f"log group {name!r} still present after {attempts} reads")


def _jwt_claims(token: str) -> dict:
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _trigger_function(ctx) -> str:
    """A Python function the pool invokes as its pre token generation trigger; returns its ARN."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-ptaud-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("trigger.py", _HANDLER)
    name = ctx.unique_name("sim2real-ptaud-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="trigger.handler", Code={"ZipFile": archive.getvalue()},
                Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _pool_with_trigger(ctx, fn_arn, version):
    """A user pool whose pre token trigger is ``fn_arn`` at ``version``; returns (pool_id, client_id)."""
    idp, lam = ctx.client("cognito-idp"), ctx.client("lambda")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ptaud-pool-"), UserPoolTier="ESSENTIALS",
        LambdaConfig={"PreTokenGenerationConfig": {"LambdaArn": fn_arn, "LambdaVersion": version}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="claims-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-pre-token", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    return pool_id, client_id


def _sign_in(idp, pool_id, client_id, username, password=None, metadata=None):
    extra = {"ClientMetadata": metadata} if metadata is not None else {}
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password or _PASSWORD}, **extra,
    )


def _first_sign_in(idp, pool_id, client_id, username, **kw):
    """Sign in, waiting out the invoke permission's propagation to the pool."""
    for attempt in range(8):
        try:
            return _sign_in(idp, pool_id, client_id, username, **kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 7:
                raise
            time.sleep(2)
    raise AssertionError("unreachable")


def _confirmed_user(idp, pool_id, username):
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A V2_0 pre token trigger can add an aud claim to the access token only with the session's
    app client ID; any other aud value is dropped while the trigger's other claims are kept.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    idp = ctx.client("cognito-idp")
    fn_arn = _trigger_function(ctx)
    pool_id, client_id = _pool_with_trigger(ctx, fn_arn, "V2_0")
    _confirmed_user(idp, pool_id, "own-audience")
    _confirmed_user(idp, pool_id, "other-audience")

    own = _jwt_claims(_first_sign_in(idp, pool_id, client_id, "own-audience")[
        "AuthenticationResult"]["AccessToken"])
    assert own.get("aud") == client_id, (
        f"aud set to the app client ID: access token aud is {own.get('aud')!r} "
        f"(client ID has {len(client_id)} chars)")
    assert own.get("client_id") == client_id and own.get("hue") == "red", (
        f"access token client_id matches: {own.get('client_id') == client_id}, "
        f"hue {own.get('hue')!r}")

    other = _jwt_claims(_sign_in(idp, pool_id, client_id, "other-audience")[
        "AuthenticationResult"]["AccessToken"])
    assert "aud" not in other, f"a foreign aud reached the access token: {other.get('aud')!r}"
    assert other.get("hue") == "red", (
        f"the trigger's other claim: access token hue is {other.get('hue')!r}, expected 'red'")
    assert other.get("client_id") == client_id and other.get("username") == "other-audience", (
        f"access token names user {other.get('username')!r}; "
        f"client_id matches: {other.get('client_id') == client_id}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
