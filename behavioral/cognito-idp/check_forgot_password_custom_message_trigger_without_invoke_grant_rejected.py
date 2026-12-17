"""forgot-password-custom-message-trigger-without-invoke-grant-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forgot-password-custom-message-trigger-without-invoke-grant-rejected"
GROUP = "lambda-trigger-permission"
SERVICES = ["cognito-idp"]

_INBOX = "success@simulator.amazonses.com"
_MEMBER = "reset-seeker"
_HANDLER = "def handler(event, context):\n    return event\n"
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_DELIVERY = {"Destination": "s***@s***", "DeliveryMedium": "EMAIL", "AttributeName": "email"}


def _cleanup_of(undo, *absent_codes: str):
    """A cleanup for ``undo``; only the resource's own not-found codes mean already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _do


def _refusal_of(call):
    """(code, message) of a refused ``call``; an accepted call raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _purge_log_group(logs, name: str) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + 120
    quiet = 0
    while quiet < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing after deletes")
            time.sleep(2)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("trigger.py", _HANDLER)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> str:
    """Create the trigger, waiting out the window in which a new role is not yet assumable."""
    pause = 2.0
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="trigger.handler", Code={"ZipFile": _package()},
                Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ForgotPassword through a pool whose CustomMessage trigger Cognito may not invoke refuses
    with UnexpectedLambdaException; granting the invoke lets the same request deliver its code.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ForgotPassword.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-fpcm-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_of(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-fpcm-fn-")[:64]
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_cleanup_of(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-fpcm-pool-"),
        AutoVerifiedAttributes=["email"],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_cleanup_of(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-fpcm-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    password = "Fp9#" + ctx.unique_name("w")[-12:] + "Lm"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=_MEMBER, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _INBOX}, {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=_MEMBER, Password=password, Permanent=True)

    # Positive control: with no trigger the reset code goes to the verified email.
    sent = idp.forgot_password(ClientId=app_id, Username=_MEMBER)["CodeDeliveryDetails"]
    assert sent == _DELIVERY, f"the untriggered reset delivered as {sent!r}"

    idp.update_user_pool(
        UserPoolId=pool_id, AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn}, UserPoolTags={"sim2real": CHECK},
    )
    wired = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["LambdaConfig"]
    assert wired.get("CustomMessage") == fn_arn, f"the CustomMessage trigger reads back as {wired!r}"

    # The function carries no resource policy, so Cognito's invocation is denied.
    got = _refusal_of(lambda: idp.forgot_password(ClientId=app_id, Username=_MEMBER))
    assert got == (
        "UnexpectedLambdaException",
        "CustomMessage invocation failed due to error AccessDeniedException.",
    ), f"the reset through an ungranted trigger answered {got!r}"
    user = idp.admin_get_user(UserPoolId=pool_id, Username=_MEMBER)
    assert user["UserStatus"] == "CONFIRMED", f"the refused reset left the user {user['UserStatus']!r}"
    signed = idp.initiate_auth(
        ClientId=app_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _MEMBER, "PASSWORD": password},
    )["AuthenticationResult"]
    assert signed.get("AccessToken"), "the current password stopped signing in after the refused reset"

    lam.add_permission(
        FunctionName=fn, StatementId="cognito-forgot-password-message",
        Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
        SourceArn=f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}",
        SourceAccount=ctx.account,
    )
    # A new resource-policy statement can take a moment to apply; only that denial is retried.
    pause = 1.0
    for attempt in range(8):
        try:
            granted = idp.forgot_password(ClientId=app_id, Username=_MEMBER)["CodeDeliveryDetails"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 8.0)
    assert granted == _DELIVERY, f"the reset through the granted trigger delivered as {granted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
