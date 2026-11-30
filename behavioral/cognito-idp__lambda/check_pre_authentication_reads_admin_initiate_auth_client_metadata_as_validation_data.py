"""pre-authentication-reads-admin-initiate-auth-client-metadata-as-validation-data."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-authentication-reads-admin-initiate-auth-client-metadata-as-validation-data"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "Gate-Keeper-42!x"

_GATE_SOURCE = """
import os


def handler(event, context):
    supplied = event["request"].get("validationData") or {}
    if "pass" not in supplied:
        raise Exception("no pass presented")
    if supplied["pass"] != os.environ["EXPECTED_PASS"]:
        raise Exception("pass does not match")
    return event
"""


def _zip_source(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("gate.py", source)
    return buf.getvalue()


def _refusal(call) -> dict:
    """The error body of ``call``; a call that succeeds raises, quoting what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the sign-in was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _make_function(ctx, lam, iam, env: dict) -> str:
    role = ctx.unique_name("sim2real-xsvc-gate-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-gate-fn-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="gate.handler",
                Code={"ZipFile": _zip_source(_GATE_SOURCE)}, Timeout=5,
                Environment={"Variables": env}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    return arn


def _sign_in(cog, pool_id, client_id, user, metadata=None):
    kwargs = {"ClientMetadata": metadata} if metadata is not None else {}
    return cog.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET}, **kwargs,
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminInitiateAuth ClientMetadata reaches the pre authentication trigger as validationData,
    so a trigger that gates on it lets the right value sign in and refuses a missing or wrong one.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-authentication.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    expected = ctx.unique_name("pass-")
    fn_arn = _make_function(ctx, lam, ctx.client("iam"), {"EXPECTED_PASS": expected})

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-gate-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_gone_ok(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-pre-auth", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreAuthentication": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="gate-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("gate-user-")
    cog.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    cog.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET,
                                Permanent=True)

    # The pool's invoke permission settles eventually; until then every sign-in is refused, so
    # the accepted value is retried to its first success before any refusal is graded.
    granted = None
    for attempt in range(10):
        try:
            granted = _sign_in(cog, pool_id, client_id, user, {"pass": expected})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UserLambdaValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    token = granted["AuthenticationResult"]["AccessToken"]
    me = cog.get_user(AccessToken=token)
    assert me["Username"] == user, f"the issued access token resolved to {me['Username']!r}"

    absent = _refusal(lambda: _sign_in(cog, pool_id, client_id, user))
    assert absent["Code"] == "UserLambdaValidationException", (
        f"a sign-in with no ClientMetadata was refused with {absent!r}"
    )
    assert absent["Message"] == "PreAuthentication failed with error no pass presented.", (
        f"the trigger saw validationData without the key: message was {absent['Message']!r}"
    )

    wrong = _refusal(lambda: _sign_in(cog, pool_id, client_id, user, {"pass": "not-" + expected}))
    assert wrong["Code"] == "UserLambdaValidationException", (
        f"a sign-in with the wrong ClientMetadata value was refused with {wrong!r}"
    )
    assert wrong["Message"] == "PreAuthentication failed with error pass does not match.", (
        f"the trigger saw a different value than the one sent: message was {wrong['Message']!r}"
    )

    status = cog.admin_get_user(UserPoolId=pool_id, Username=user)
    assert status["UserStatus"] == "CONFIRMED" and status["Enabled"] is True, (
        f"refused sign-ins changed the user: {status['UserStatus']!r}, enabled={status['Enabled']!r}"
    )

    again = _sign_in(cog, pool_id, client_id, user, {"pass": expected})
    second = cog.get_user(AccessToken=again["AuthenticationResult"]["AccessToken"])
    assert second["Username"] == user, (
        f"the accepted value no longer signs in after the refusals: {second['Username']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
