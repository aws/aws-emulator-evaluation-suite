"""sign-up-rejects-auto-verify-email-for-a-user-without-an-email."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-rejects-auto-verify-email-for-a-user-without-an-email"

SERVICES = ["cognito-idp"]
GROUP = "lambda-triggers"

# The trigger confirms every sign-up and marks its email verified, whether or not one was given.
_TRIGGER = (
    "def handler(event, context):\n"
    "    event['response']['autoConfirmUser'] = True\n"
    "    event['response']['autoVerifyEmail'] = True\n"
    "    return event\n"
)
_PASSWORD = "Verify-Example-4k!"
_EMAIL = "success@simulator.amazonses.com"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group {name} kept returning for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the trigger, retrying while the new role is not yet assumable by Lambda."""
    delay = 2.0
    attempt = 0
    while True:
        attempt += 1
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip(_TRIGGER)}, Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidParameterValueException" or attempt >= 10:
                raise
            if _time_left(ctx) < delay + 60:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A pre sign-up answer setting autoVerifyEmail for a user with no email attribute refuses
    SignUp and creates no user, while the same answer verifies a user who gives an email.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_SignUp.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cog = ctx.client("cognito-idp")

    role_name = ctx.unique_name("sim2real-behav-autoverify-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-behav-autoverify-")
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = _create_function(ctx, lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-autoverify-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: cog.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))

    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-autoverify", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreSignUp": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="autoverify-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    # Positive control: with an email attribute, both answers are applied.
    control_user = ctx.unique_name("control-")
    control = cog.sign_up(ClientId=client_id, Username=control_user, Password=_PASSWORD,
                          UserAttributes=[{"Name": "email", "Value": _EMAIL}])
    assert control["UserConfirmed"] is True, (
        f"the trigger's autoConfirmUser answer was not applied to SignUp: {control!r}"
    )
    attrs = {a["Name"]: a["Value"] for a in
             cog.admin_get_user(UserPoolId=pool_id, Username=control_user)["UserAttributes"]}
    assert attrs.get("email_verified") == "true", (
        f"autoVerifyEmail did not mark the control user's email verified: {attrs!r}"
    )

    # The one broken thing: the same answers for a sign-up that carries no email attribute.
    refused_user = ctx.unique_name("refused-")
    got = _refusal(lambda: cog.sign_up(ClientId=client_id, Username=refused_user,
                                       Password=_PASSWORD))
    expected = ("InvalidLambdaResponseException",
                "Email auto verified was set to true, but no email was provided during signup.")
    assert got == expected, f"SignUp with autoVerifyEmail and no email gave {got!r}"

    absent = _refusal(lambda: cog.admin_get_user(UserPoolId=pool_id, Username=refused_user))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"the refused sign-up left a user behind; AdminGetUser gave {absent!r}"
    )

    # Adding the email attribute is the only change, and the same username now signs up.
    retried = cog.sign_up(ClientId=client_id, Username=refused_user, Password=_PASSWORD,
                          UserAttributes=[{"Name": "email", "Value": _EMAIL}])
    assert retried["UserConfirmed"] is True, (
        f"the retried sign-up was not confirmed by the trigger: {retried!r}"
    )
    retried_attrs = {a["Name"]: a["Value"] for a in
                     cog.admin_get_user(UserPoolId=pool_id, Username=refused_user)["UserAttributes"]}
    assert (retried_attrs.get("email"), retried_attrs.get("email_verified")) == (_EMAIL, "true"), (
        f"the retried user's email attributes were {retried_attrs!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
