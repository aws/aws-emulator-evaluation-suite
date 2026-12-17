"""sign-up-with-a-nonconforming-password-runs-the-pre-sign-up-trigger-before-it-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-with-a-nonconforming-password-runs-the-pre-sign-up-trigger-before-it-is-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

# Meets every rule of the pool's policy but the uppercase one; the neighbour adds one capital.
_NO_UPPERCASE = "copper-kettle-58#"
_CONFORMING = "Copper-kettle-58#"
_VETO = "applicant vetoed by screening"

_SCREEN = f"""
def handler(event, context):
    if (event["request"].get("clientMetadata") or {{}}).get("screen") == "veto":
        raise Exception({_VETO!r})
    event["response"]["autoConfirmUser"] = True
    return event
"""


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("screen.py", source)
    return buf.getvalue()


def _refused(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an answer instead raises, quoting it."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the request returned {answer!r}")


def _undo(fn, *not_found: str):
    """A cleanup calling ``fn()`` that tolerates only the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _screen_function(ctx, iam, lam) -> str:
    role = ctx.unique_name("sim2real-xsvc-screen-role-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(policy),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-screen-fn-")
    for attempt in range(10):
        try:
            fn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=arn, Handler="screen.handler",
                Code={"ZipFile": _archive(_SCREEN)}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda refuses a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn["FunctionArn"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SignUp with a password the pool's policy refuses still runs the pre sign-up trigger, whose
    veto is returned first; else InvalidPasswordException, no user, and one capital lets it confirm.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    fn_arn = _screen_function(ctx, iam, lam)
    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-screen-pool-"),
        Policies={"PasswordPolicy": {
            "MinimumLength": 10, "RequireUppercase": True, "RequireLowercase": True,
            "RequireNumbers": True, "RequireSymbols": True}},
        LambdaConfig={"PreSignUp": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = created["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="pool-invokes-screen", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=created["Arn"],
        SourceAccount=ctx.account,
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-screen-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app),
                         "ResourceNotFoundException"))

    policy_refusal = ("InvalidPasswordException",
                      "Password did not conform with policy: Password must have uppercase characters")

    # The trigger's veto on its own, with a conforming password.
    vetoed_name = ctx.unique_name("sim2real-vetoed-")
    vetoed = _refused(lambda: idp.sign_up(
        ClientId=app, Username=vetoed_name, Password=_CONFORMING,
        ClientMetadata={"screen": "veto"}))
    assert vetoed == ("UserLambdaValidationException", f"PreSignUp failed with error {_VETO}."), (
        f"a vetoing pre sign-up trigger should refuse SignUp, got {vetoed!r}"
    )

    applicant = ctx.unique_name("sim2real-applicant-")
    both = _refused(lambda: idp.sign_up(
        ClientId=app, Username=applicant, Password=_NO_UPPERCASE,
        ClientMetadata={"screen": "veto"}))
    assert both == ("UserLambdaValidationException", f"PreSignUp failed with error {_VETO}."), (
        f"a nonconforming password should still reach the vetoing trigger first, got {both!r}"
    )
    alone = _refused(lambda: idp.sign_up(ClientId=app, Username=applicant, Password=_NO_UPPERCASE))
    assert alone == policy_refusal, f"a password with no uppercase letter gave {alone!r}"

    for who in (applicant, vetoed_name):
        missing = _refused(lambda who=who: idp.admin_get_user(UserPoolId=pool_id, Username=who))
        assert missing == ("UserNotFoundException", "User does not exist."), (
            f"a refused SignUp must create no user, AdminGetUser gave {missing!r}"
        )

    accepted = idp.sign_up(ClientId=app, Username=applicant, Password=_CONFORMING)
    assert accepted["UserConfirmed"] is True, (
        f"with a conforming password the trigger's autoConfirmUser should apply, got {accepted!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=applicant)["UserStatus"]
    assert status == "CONFIRMED", f"the accepted applicant's status was {status!r}"
    result = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": applicant, "PASSWORD": _CONFORMING},
    )["AuthenticationResult"]
    assert result.get("IdToken"), f"the confirmed applicant should sign in, got {result!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
