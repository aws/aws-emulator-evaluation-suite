"""sign-up-user-confirmed-follows-each-pre-sign-up-trigger-decision."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-user-confirmed-follows-each-pre-sign-up-trigger-decision"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_PASSWORD = "Lantern-Field-63!"
_MAILBOX = "success@simulator.amazonses.com"

# Confirms and verifies the email only as far as the request's client metadata asks.
_DECIDER = """
def handler(event, context):
    meta = event["request"].get("clientMetadata") or {}
    event["response"]["autoConfirmUser"] = meta.get("confirm") == "yes"
    event["response"]["autoVerifyEmail"] = meta.get("verify") == "yes"
    return event
"""


def _bundle(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("decider.py", source)
    return buf.getvalue()


def _denial(call) -> tuple[str, str]:
    """(code, message) of the refusal; a success raises with what came back."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, it returned {out!r}")


def _cleanup(fn, *absent_codes: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _decider(ctx, iam, lam) -> str:
    role = ctx.unique_name("sim2real-xsvc-decider-role-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn_name = ctx.unique_name("sim2real-xsvc-decider-fn-")
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="decider.handler", Code={"ZipFile": _bundle(_DECIDER)},
                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # The role is refused until IAM has propagated it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_cleanup(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return made["FunctionArn"]


def _attrs(idp, pool_id: str, username: str) -> tuple[str, dict]:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return user["UserStatus"], {a["Name"]: a["Value"] for a in user["UserAttributes"]}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SignUp's UserConfirmed reports each request's pre sign-up decision: true signs in at once,
    false leaves the user UNCONFIRMED until confirmed, and auto-verify without confirm is refused.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    fn_arn = _decider(ctx, iam, lam)
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-decider-pool-"),
        LambdaConfig={"PreSignUp": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="pool-asks-decider", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-decider-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_cleanup(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    def sign_in(username: str):
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD})

    trusted = ctx.unique_name("sim2real-trusted-")
    yes = idp.sign_up(ClientId=client_id, Username=trusted, Password=_PASSWORD,
                      UserAttributes=[{"Name": "email", "Value": _MAILBOX}],
                      ClientMetadata={"confirm": "yes", "verify": "yes"})
    assert yes["UserConfirmed"] is True, f"autoConfirmUser=true should report true, got {yes!r}"
    status, attrs = _attrs(idp, pool_id, trusted)
    assert (status, attrs.get("email_verified")) == ("CONFIRMED", "true"), (
        f"the confirmed sign-up reads status {status!r}, email_verified {attrs.get('email_verified')!r}"
    )
    assert sign_in(trusted)["AuthenticationResult"].get("AccessToken"), (
        "a user the trigger confirmed should sign in"
    )

    # Verifying an email while leaving the user unconfirmed is a reply Cognito refuses.
    mixed = ctx.unique_name("sim2real-mixed-")
    refused = _denial(lambda: idp.sign_up(
        ClientId=client_id, Username=mixed, Password=_PASSWORD,
        UserAttributes=[{"Name": "email", "Value": _MAILBOX}],
        ClientMetadata={"confirm": "no", "verify": "yes"}))
    assert refused == ("InvalidLambdaResponseException",
                       "Phone or email cannot be auto verified, when user is not being auto confirmed."), (
        f"autoVerifyEmail without autoConfirmUser gave {refused!r}"
    )
    gone = _denial(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=mixed))
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"the refused trigger reply must create no user, AdminGetUser gave {gone!r}"
    )

    pending = ctx.unique_name("sim2real-pending-")
    no = idp.sign_up(ClientId=client_id, Username=pending, Password=_PASSWORD,
                     UserAttributes=[{"Name": "email", "Value": _MAILBOX}],
                     ClientMetadata={"confirm": "no"})
    assert no["UserConfirmed"] is False, f"autoConfirmUser=false should report false, got {no!r}"
    assert yes["UserSub"] != no["UserSub"], "two sign-ups must receive distinct subs"
    status, attrs = _attrs(idp, pool_id, pending)
    assert (status, attrs.get("email_verified")) == ("UNCONFIRMED", "false"), (
        f"the unconfirmed sign-up reads status {status!r}, "
        f"email_verified {attrs.get('email_verified')!r}"
    )
    assert attrs.get("sub") == no["UserSub"], (
        f"AdminGetUser sub {attrs.get('sub')!r} differs from SignUp's UserSub"
    )
    blocked = _denial(lambda: sign_in(pending))
    assert blocked == ("UserNotConfirmedException", "User is not confirmed."), (
        f"an unconfirmed user's sign-in gave {blocked!r}"
    )

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=pending)
    status, _ = _attrs(idp, pool_id, pending)
    assert status == "CONFIRMED", f"after AdminConfirmSignUp the status was {status!r}"
    assert sign_in(pending)["AuthenticationResult"].get("AccessToken"), (
        "the user should sign in once confirmed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
