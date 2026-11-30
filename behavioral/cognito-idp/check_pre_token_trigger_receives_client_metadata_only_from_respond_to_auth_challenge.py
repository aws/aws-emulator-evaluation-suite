"""pre-token-trigger-receives-client-metadata-only-from-respond-to-auth-challenge."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-trigger-receives-client-metadata-only-from-respond-to-auth-challenge"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp"]

_PASSWORD = "Metadata-Pw8!xyz"
_TEMPORARY = "Temporary-Pw3!ab"

_HANDLER = r'''
import json
def handler(event, context):
    seen = event["request"].get("clientMetadata")
    event["response"] = {"claimsOverrideDetails": {"claimsToAddOrOverride": {
        "seen_metadata": json.dumps(seen, sort_keys=True)}}}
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
    role = ctx.unique_name("sim2real-ptmd-role-")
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
    name = ctx.unique_name("sim2real-ptmd-fn-")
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
        PoolName=ctx.unique_name("sim2real-ptmd-pool-"), UserPoolTier="ESSENTIALS",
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


def _seen(result) -> str:
    return _jwt_claims(result["AuthenticationResult"]["IdToken"]).get("seen_metadata")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ClientMetadata on AdminRespondToAuthChallenge reaches the pre token trigger; the same
    parameter on AdminInitiateAuth, by password or refresh token, does not.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html
    """
    idp = ctx.client("cognito-idp")
    fn_arn = _trigger_function(ctx)
    pool_id, client_id = _pool_with_trigger(ctx, fn_arn, "V1_0")
    # A confirmed bystander signs in first: the challenge step below does not invoke the trigger,
    # so the answer to it would otherwise be the first call the invoke permission must serve.
    bystander = "warmup-member"
    idp.admin_create_user(UserPoolId=pool_id, Username=bystander, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=bystander, Password=_PASSWORD,
                                Permanent=True)
    _first_sign_in(idp, pool_id, client_id, bystander)

    username = "metadata-member"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
                          TemporaryPassword=_TEMPORARY)

    challenge = _sign_in(idp, pool_id, client_id, username, password=_TEMPORARY,
                         metadata={"stage": "initiate"})
    assert challenge.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a temporary password led to {challenge.get('ChallengeName')!r}, "
        "expected NEW_PASSWORD_REQUIRED")
    assert "AuthenticationResult" not in challenge, "tokens were issued before the challenge"

    answered = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=challenge["Session"],
        ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": _PASSWORD},
        ClientMetadata={"stage": "respond", "locale": "en-US"},
    )
    expected = json.dumps({"locale": "en-US", "stage": "respond"}, sort_keys=True)
    assert _seen(answered) == expected, (
        f"after RespondToAuthChallenge the trigger saw {_seen(answered)!r}, expected {expected!r}")

    by_password = _sign_in(idp, pool_id, client_id, username, metadata={"stage": "initiate"})
    assert _seen(by_password) == "null", (
        f"after password AdminInitiateAuth the trigger saw {_seen(by_password)!r}, expected 'null'")

    by_refresh = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": by_password["AuthenticationResult"]["RefreshToken"]},
        ClientMetadata={"stage": "refresh"},
    )
    assert _seen(by_refresh) == "null", (
        f"after refresh-token AdminInitiateAuth the trigger saw {_seen(by_refresh)!r}, "
        "expected 'null'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
