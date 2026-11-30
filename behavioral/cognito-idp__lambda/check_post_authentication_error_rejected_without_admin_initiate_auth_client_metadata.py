"""post-authentication-error-rejected-without-admin-initiate-auth-client-metadata."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-authentication-error-rejected-without-admin-initiate-auth-client-metadata"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "After-Login-77!q"

_AFTER_SOURCE = """
def handler(event, context):
    if event["userName"].startswith("held-"):
        keys = sorted((event["request"].get("clientMetadata") or {}).keys())
        raise Exception("metadata keys: " + (",".join(keys) or "none"))
    return event
"""


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("after.py", source)
    return buf.getvalue()


def _refused(call) -> dict:
    """The full error response of ``call``; a success raises, naming what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the sign-in was expected to be refused but returned {answer!r}")


def _tolerate_missing(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _post_auth_function(ctx, lam, iam) -> str:
    role = ctx.unique_name("sim2real-xsvc-after-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerate_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-after-fn-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="after.handler",
                Code={"ZipFile": _archive(_AFTER_SOURCE)}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role IAM has not propagated yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_tolerate_missing(lambda: lam.delete_function(FunctionName=name),
                                     "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A post authentication trigger that raises fails the sign-in with no tokens, and the trigger
    does not receive the ClientMetadata sent to AdminInitiateAuth; other users still sign in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-post-authentication.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _post_auth_function(ctx, lam, ctx.client("iam"))

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-after-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_tolerate_missing(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                                     "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-post-auth", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PostAuthentication": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="after-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    held = ctx.unique_name("held-")
    free = ctx.unique_name("free-")
    for user in (held, free):
        cog.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
        cog.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET,
                                    Permanent=True)

    def sign_in(user):
        return cog.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
            ClientMetadata={"origin": "kiosk", "shift": "night"},
        )

    # Until the invoke permission settles every sign-in fails, so the free user is retried
    # to its first success before the held user's refusal is graded.
    tokens = None
    for attempt in range(10):
        try:
            tokens = sign_in(free)["AuthenticationResult"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UserLambdaValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    me = cog.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == free, f"the free user's access token resolved to {me['Username']!r}"

    # _refused fails when the sign-in returns a result, so reaching the asserts below proves no
    # tokens were issued to the held user.
    error = _refused(lambda: sign_in(held))["Error"]
    assert error["Code"] == "UserLambdaValidationException", (
        f"a raising post authentication trigger surfaced as {error!r}"
    )
    assert error["Message"] == "PostAuthentication failed with error metadata keys: none.", (
        f"the trigger's message, which lists the ClientMetadata keys it saw, was {error['Message']!r}"
    )

    held_user = cog.admin_get_user(UserPoolId=pool_id, Username=held)
    assert held_user["UserStatus"] == "CONFIRMED" and held_user["Enabled"] is True, (
        f"the refused sign-in changed the user: {held_user['UserStatus']!r}, "
        f"enabled={held_user['Enabled']!r}"
    )

    again = sign_in(free)["AuthenticationResult"]
    second = cog.get_user(AccessToken=again["AccessToken"])
    assert second["Username"] == free, (
        f"the free user no longer signs in after the refusal: {second['Username']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
