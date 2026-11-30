"""pre-sign-up-auto-verify-email-without-email-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-sign-up-auto-verify-email-without-email-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "Verify-Flag-31!m"
_MAILBOX = "success@simulator.amazonses.com"

_VERIFY_SOURCE = """
def handler(event, context):
    event["response"]["autoConfirmUser"] = True
    event["response"]["autoVerifyEmail"] = True
    return event
"""


def _packed(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("verify.py", source)
    return buf.getvalue()


def _code_of(call) -> dict:
    """The error ``call`` raises; a success raises too, quoting what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _skip_missing(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _verify_function(ctx, lam, iam) -> str:
    role = ctx.unique_name("sim2real-xsvc-verify-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_skip_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-verify-fn-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="verify.handler",
                Code={"ZipFile": _packed(_VERIFY_SOURCE)}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_skip_missing(lambda: lam.delete_function(FunctionName=name),
                                 "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pre sign-up trigger that sets autoVerifyEmail fails SignUp for a user with no email and
    creates nobody, while the same trigger confirms and verifies a user who has one.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    fn_arn = _verify_function(ctx, lam, ctx.client("iam"))

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-verify-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_skip_missing(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                                 "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-pre-sign-up", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreSignUp": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="verify-client",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    with_mail = ctx.unique_name("mailed-")
    # Until the pool's invoke permission settles the trigger cannot run and SignUp is refused.
    for attempt in range(10):
        try:
            cog.sign_up(ClientId=client_id, Username=with_mail, Password=_SECRET,
                        UserAttributes=[{"Name": "email", "Value": _MAILBOX}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    mailed = cog.admin_get_user(UserPoolId=pool_id, Username=with_mail)
    attrs = {a["Name"]: a["Value"] for a in mailed["UserAttributes"]}
    assert mailed["UserStatus"] == "CONFIRMED", (
        f"the user with an email is {mailed['UserStatus']!r}, not auto-confirmed"
    )
    assert attrs.get("email_verified") == "true", (
        f"autoVerifyEmail left email_verified as {attrs.get('email_verified')!r}"
    )

    bare = ctx.unique_name("bare-")
    error = _code_of(lambda: cog.sign_up(ClientId=client_id, Username=bare, Password=_SECRET))
    assert error["Code"] == "InvalidLambdaResponseException", (
        f"SignUp with autoVerifyEmail and no email was refused with {error!r}"
    )
    assert error["Message"] == (
        "Email auto verified was set to true, but no email was provided during signup."
    ), (
        f"the refusal message was {error['Message']!r}"
    )
    missing = _code_of(lambda: cog.admin_get_user(UserPoolId=pool_id, Username=bare))
    assert missing["Code"] == "UserNotFoundException", (
        f"the refused sign-up still left a user behind: AdminGetUser gave {missing!r}"
    )
    assert missing["Message"] == "User does not exist.", (
        f"AdminGetUser for the refused user said {missing['Message']!r}"
    )

    signed = cog.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": with_mail, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    me = cog.get_user(AccessToken=signed["AccessToken"])
    assert me["Username"] == with_mail, f"the verified user's token resolved to {me!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
