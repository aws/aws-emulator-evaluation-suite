"""update-user-attributes-custom-message-trigger-without-invoke-grant-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-attributes-custom-message-trigger-without-invoke-grant-rejected"
GROUP = "lambda-trigger-permission"
SERVICES = ["cognito-idp", "lambda"]

_FIRST_MAIL = "success@simulator.amazonses.com"
_SECOND_MAIL = "ooto@simulator.amazonses.com"
_TRIGGER_SOURCE = (
    "def handler(event, context):\n"
    "    return event\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _TRIGGER_SOURCE)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the trigger function, retrying while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip_handler()},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 10.0)
    raise AssertionError("unreachable")


def _email_of(idp, access_token: str) -> tuple:
    """(email, email_verified) as GetUser reports them."""
    attrs = idp.get_user(AccessToken=access_token)["UserAttributes"]
    by_name = {a["Name"]: a["Value"] for a in attrs}
    return by_name["email"], by_name.get("email_verified")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CustomMessage trigger Cognito may not invoke fails UpdateUserAttributes on email with
    UnexpectedLambdaException, though the new email is stored unverified; an invoke grant clears it.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-cm-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-cm-fn-")[:64]
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cm-pool-"),
        AutoVerifiedAttributes=["email"],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-cm-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "member-one"
    password = "Pw-" + ctx.unique_name("q")[-12:] + "-a9Z!"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        UserAttributes=[
            {"Name": "email", "Value": _FIRST_MAIL},
            {"Name": "email_verified", "Value": "true"},
        ],
        MessageAction="SUPPRESS",
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    token = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]

    # Positive control: with no trigger configured the email change goes through.
    idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "email", "Value": _SECOND_MAIL}]
    )
    control = _email_of(idp, token)
    assert control == (_SECOND_MAIL, "false"), f"control email change not stored unverified: {control!r}"

    idp.update_user_pool(
        UserPoolId=pool_id,
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomMessage": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )
    trigger = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["LambdaConfig"]
    assert trigger.get("CustomMessage") == fn_arn, f"trigger not configured: {trigger!r}"

    # The function has no resource policy, so Cognito is denied the invocation.
    change = [{"Name": "email", "Value": _FIRST_MAIL}]
    got = _refusal(lambda: idp.update_user_attributes(AccessToken=token, UserAttributes=change))
    assert got == (
        "UnexpectedLambdaException",
        "CustomMessage invocation failed due to error AccessDeniedException.",
    ), f"expected the denied CustomMessage invocation to refuse the update, got {got!r}"
    # The attribute is written before the verification message is built, so it stays.
    after_refusal = _email_of(idp, token)
    assert after_refusal == (_FIRST_MAIL, "false"), (
        f"expected the refused change stored unverified, got {after_refusal!r}"
    )

    lam.add_permission(
        FunctionName=fn_name,
        StatementId="cognito-custom-message",
        Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com",
        SourceArn=f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}",
        SourceAccount=ctx.account,
    )
    change = [{"Name": "email", "Value": _SECOND_MAIL}]
    # A new resource-policy statement can take a moment to apply; retry only the denial.
    delay = 1.0
    for attempt in range(8):
        try:
            idp.update_user_attributes(AccessToken=token, UserAttributes=change)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 8.0)
    granted = _email_of(idp, token)
    assert granted == (_SECOND_MAIL, "false"), f"email change after the grant not stored: {granted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
