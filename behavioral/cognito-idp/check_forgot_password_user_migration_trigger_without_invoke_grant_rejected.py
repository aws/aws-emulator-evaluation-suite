"""forgot-password-user-migration-trigger-without-invoke-grant-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forgot-password-user-migration-trigger-without-invoke-grant-rejected"
GROUP = "lambda-trigger-permission"
SERVICES = ["cognito-idp"]

_INBOX = "success@simulator.amazonses.com"
_RESIDENT = "pool-resident"
_NEWCOMER = "legacy-arrival"
_HANDLER = (
    "def handler(event, context):\n"
    "    if event['triggerSource'] == 'UserMigration_ForgotPassword':\n"
    "        event['response']['userAttributes'] = {\n"
    "            'email': 'success@simulator.amazonses.com', 'email_verified': 'true'}\n"
    "        event['response']['messageAction'] = 'SUPPRESS'\n"
    "    return event\n"
)
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_MIGRATION_REFUSAL = "Exception migrating user in app client"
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
    """ForgotPassword for a username the pool lacks refuses with UserNotFoundException naming the
    app client when Cognito may not invoke the UserMigration trigger, and migrates once it may.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-migrate-user.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-fpum-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_of(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-fpum-fn-")[:64]
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_cleanup_of(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-fpum-pool-"),
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"UserMigration": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_cleanup_of(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-fpum-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    idp.admin_create_user(
        UserPoolId=pool_id, Username=_RESIDENT, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _INBOX}, {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=_RESIDENT,
        Password="Um4$" + ctx.unique_name("r")[-12:] + "Qa", Permanent=True,
    )

    # Positive control: a user the pool already holds resets without the migration trigger.
    sent = idp.forgot_password(ClientId=app_id, Username=_RESIDENT)["CodeDeliveryDetails"]
    assert sent == _DELIVERY, f"the resident user's reset delivered as {sent!r}"

    # The function carries no resource policy, so the migration lookup is denied.
    code, message = _refusal_of(lambda: idp.forgot_password(ClientId=app_id, Username=_NEWCOMER))
    stem, _, named = message.rpartition(" ")
    assert (code, stem, named == app_id) == ("UserNotFoundException", _MIGRATION_REFUSAL, True), (
        f"the reset of an unknown user through an ungranted migration trigger answered {code!r} "
        f"with {stem!r} naming {'this' if named == app_id else 'another'} app client"
    )
    missing = _refusal_of(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=_NEWCOMER))
    assert missing == ("UserNotFoundException", "User does not exist."), (
        f"after the refused migration the unknown user reads as {missing!r}"
    )

    lam.add_permission(
        FunctionName=fn, StatementId="cognito-user-migration",
        Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
        SourceArn=f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}",
        SourceAccount=ctx.account,
    )
    # A new resource-policy statement can take a moment to apply; only that denial is retried.
    pause = 1.0
    for attempt in range(8):
        try:
            granted = idp.forgot_password(ClientId=app_id, Username=_NEWCOMER)["CodeDeliveryDetails"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UserNotFoundException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 8.0)
    assert granted == _DELIVERY, f"the migrated user's reset delivered as {granted!r}"
    arrived = idp.admin_get_user(UserPoolId=pool_id, Username=_NEWCOMER)
    attrs = {a["Name"]: a["Value"] for a in arrived["UserAttributes"]}
    assert (arrived["UserStatus"], attrs.get("email")) == ("CONFIRMED", _INBOX), (
        f"the migrated user reads as {arrived['UserStatus']!r} with email {attrs.get('email')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
