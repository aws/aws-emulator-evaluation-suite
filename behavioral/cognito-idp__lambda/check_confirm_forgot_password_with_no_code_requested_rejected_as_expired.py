"""confirm-forgot-password-with-no-code-requested-rejected-as-expired."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-forgot-password-with-no-code-requested-rejected-as-expired"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_ORIGINAL = "Granite-Bridge-24$"
_REPLACEMENT = "Willow-Stream-81@"
_MAILBOX = "success@simulator.amazonses.com"
_EXPIRED = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
_MISMATCH = ("CodeMismatchException", "Invalid verification code provided, please try again.")

# Confirms the applicant and marks the email it signed up with as verified.
_ENROL = """
def handler(event, context):
    event["response"]["autoConfirmUser"] = True
    event["response"]["autoVerifyEmail"] = True
    return event
"""


def _payload(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("enrol.py", source)
    return buf.getvalue()


def _rejection(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; a success raises, quoting the answer."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused, it returned {reply!r}")


def _delete_later(fn, *gone_codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _enrol_function(ctx, iam, lam) -> str:
    role = ctx.unique_name("sim2real-xsvc-enrol-role-")
    doc = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=doc,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_delete_later(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn_name = ctx.unique_name("sim2real-xsvc-enrol-fn-")
    for attempt in range(10):
        try:
            fn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="enrol.handler", Code={"ZipFile": _payload(_ENROL)},
                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM is still propagating.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_delete_later(lambda: lam.delete_function(FunctionName=fn_name),
                                 "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn["FunctionArn"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ConfirmForgotPassword before any ForgotPassword is refused as ExpiredCodeException and keeps
    the password; once a code is sent to the trigger-verified email, a wrong one is a mismatch.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pool-managing-errors.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    fn_arn = _enrol_function(ctx, iam, lam)
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-enrol-pool-"),
        LambdaConfig={"PreSignUp": fn_arn},
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_delete_later(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                 "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="pool-runs-enrol", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-enrol-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        PreventUserExistenceErrors="ENABLED",
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_delete_later(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    member = ctx.unique_name("sim2real-member-")
    joined = idp.sign_up(ClientId=client_id, Username=member, Password=_ORIGINAL,
                         UserAttributes=[{"Name": "email", "Value": _MAILBOX}])
    assert joined["UserConfirmed"] is True, f"the trigger should confirm the member, got {joined!r}"
    user = idp.admin_get_user(UserPoolId=pool_id, Username=member)
    verified = {a["Name"]: a["Value"] for a in user["UserAttributes"]}.get("email_verified")
    assert verified == "true", f"the trigger's autoVerifyEmail left email_verified {verified!r}"

    def confirm(username: str, code: str):
        return idp.confirm_forgot_password(
            ClientId=client_id, Username=username, ConfirmationCode=code, Password=_REPLACEMENT)

    def sign_in(password: str):
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": member, "PASSWORD": password})

    unrequested = _rejection(lambda: confirm(member, "000000"))
    assert unrequested == _EXPIRED, (
        f"ConfirmForgotPassword with no code requested gave {unrequested!r}"
    )
    # With user existence errors prevented, an unknown username answers like a known one.
    stranger = _rejection(lambda: confirm(ctx.unique_name("sim2real-nobody-"), "000000"))
    assert stranger == _EXPIRED, (
        f"ConfirmForgotPassword for a user that does not exist gave {stranger!r}"
    )

    kept = _rejection(lambda: sign_in(_REPLACEMENT))
    assert kept == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the refused reset must not install the new password, its sign-in gave {kept!r}"
    )
    assert sign_in(_ORIGINAL)["AuthenticationResult"].get("AccessToken"), (
        "the original password should still sign in after the refused reset"
    )

    sent = idp.forgot_password(ClientId=client_id, Username=member)["CodeDeliveryDetails"]
    assert (sent.get("DeliveryMedium"), sent.get("AttributeName")) == ("EMAIL", "email"), (
        f"the reset code should go to the trigger-verified email, delivery was {sent!r}"
    )
    # A six-digit code the service drew; all zeros matches it only by a one-in-a-million chance.
    wrong = _rejection(lambda: confirm(member, "000000"))
    assert wrong == _MISMATCH, f"a wrong code after ForgotPassword gave {wrong!r}"
    assert sign_in(_ORIGINAL)["AuthenticationResult"].get("AccessToken"), (
        "a mismatched code must leave the original password in place"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
