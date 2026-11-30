"""v1-pre-token-trigger-overrides-of-sub-token-use-and-cognito-claims-are-ignored."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "v1-pre-token-trigger-overrides-of-sub-token-use-and-cognito-claims-are-ignored"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp"]

_PASSWORD = "Reserved-Claim-Pw4!"
_FORGED = "forged-by-trigger"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_HANDLER = r'''
def handler(event, context):
    forged = "forged-by-trigger"
    event["response"] = {"claimsOverrideDetails": {"claimsToAddOrOverride": {
        "sub": forged, "token_use": forged, "cognito:username": forged,
        "cognito:tier": forged, "iss": forged, "badge": "silver"}}}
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
    role = ctx.unique_name("sim2real-ptres-role-")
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
    name = ctx.unique_name("sim2real-ptres-fn-")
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
        PoolName=ctx.unique_name("sim2real-ptres-pool-"), UserPoolTier="ESSENTIALS",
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
    """A V1_0 pre token trigger adds a new claim to the ID token, but its values for sub, token_use,
    iss, cognito:username and any other cognito: claim are discarded and Cognito's own stand.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    idp = ctx.client("cognito-idp")
    fn_arn = _trigger_function(ctx)
    pool_id, client_id = _pool_with_trigger(ctx, fn_arn, "V1_0")
    username = "reserved-claims-member"
    _confirmed_user(idp, pool_id, username)
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    real_sub = {a["Name"]: a["Value"] for a in attrs}["sub"]
    assert _UUID.fullmatch(real_sub) and real_sub != _FORGED, (
        f"AdminGetUser sub is not a lowercase UUID ({len(real_sub)} chars)")

    tokens = _first_sign_in(idp, pool_id, client_id, username)["AuthenticationResult"]
    id_claims = _jwt_claims(tokens["IdToken"])
    access = _jwt_claims(tokens["AccessToken"])

    assert id_claims.get("badge") == "silver", (
        f"the trigger's new claim: ID token badge is {id_claims.get('badge')!r}, expected 'silver'")
    assert id_claims.get("sub") == real_sub, (
        f"ID token sub {id_claims.get('sub')!r} is not the user's own sub (shape {len(real_sub)} chars)")
    assert id_claims.get("token_use") == "id", (
        f"ID token token_use is {id_claims.get('token_use')!r}, expected 'id'")
    assert id_claims.get("cognito:username") == username, (
        f"ID token cognito:username is {id_claims.get('cognito:username')!r}, expected {username!r}")
    assert "cognito:tier" not in id_claims, (
        f"a cognito: claim the trigger invented reached the ID token: {id_claims.get('cognito:tier')!r}")
    for label, claims in (("ID", id_claims), ("access", access)):
        issuer = urlsplit(str(claims.get("iss")))
        assert issuer.netloc and issuer.path == f"/{pool_id}", (
            f"{label} token iss path is {issuer.path!r}, expected the pool's issuer path "
            f"'/<pool id>' ({len(pool_id)} chars)")
    assert access.get("token_use") == "access", (
        f"access token token_use is {access.get('token_use')!r}, expected 'access'")
    assert access.get("sub") == real_sub and access.get("username") == username, (
        f"access token identifies {access.get('username')!r}, expected {username!r} and its own sub")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
