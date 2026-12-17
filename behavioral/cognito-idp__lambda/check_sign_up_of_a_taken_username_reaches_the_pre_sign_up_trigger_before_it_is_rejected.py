"""sign-up-of-a-taken-username-reaches-the-pre-sign-up-trigger-before-it-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-of-a-taken-username-reaches-the-pre-sign-up-trigger-before-it-is-rejected"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_FIRST_PASSWORD = "Orchard-Gate-47%"
_SECOND_PASSWORD = "Harbor-Lamp-92&"
_HOLD_REASON = "registration is paused for this applicant"

# The trigger confirms every applicant unless the request's client metadata asks it to refuse.
_TRIGGER = f"""
def handler(event, context):
    meta = event["request"].get("clientMetadata") or {{}}
    if meta.get("gate") == "refuse":
        raise Exception({_HOLD_REASON!r})
    event["response"]["autoConfirmUser"] = True
    return event
"""


def _zip_of(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("gate.py", source)
    return buf.getvalue()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *gone: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _trigger_function(ctx, iam, lam) -> str:
    """A Python function under a role of its own, returned as its ARN once Active."""
    role_name = ctx.unique_name("sim2real-xsvc-gate-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-gate-fn-")
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="gate.handler", Code={"ZipFile": _zip_of(_TRIGGER)},
                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return created["FunctionArn"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SignUp of a taken username still runs the pre sign-up trigger, whose refusal is returned
    first; with the trigger allowing it, UsernameExistsException, and the account is unchanged.
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    fn_arn = _trigger_function(ctx, iam, lam)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-gate-pool-"),
        Policies={"PasswordPolicy": {
            "MinimumLength": 8, "RequireUppercase": True, "RequireLowercase": True,
            "RequireNumbers": True, "RequireSymbols": True}},
        LambdaConfig={"PreSignUp": fn_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-pre-sign-up", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"], SourceAccount=ctx.account,
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-gate-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    owner = ctx.unique_name("sim2real-owner-")
    first = idp.sign_up(
        ClientId=client_id, Username=owner, Password=_FIRST_PASSWORD,
        UserAttributes=[{"Name": "name", "Value": "First Holder"}],
    )
    assert first["UserConfirmed"] is True, (
        f"the trigger's autoConfirmUser should confirm the first sign-up, got {first!r}"
    )

    # The trigger's refusal on its own: a fresh username with the refusing metadata.
    newcomer = ctx.unique_name("sim2real-newcomer-")
    held = _refusal(lambda: idp.sign_up(
        ClientId=client_id, Username=newcomer, Password=_FIRST_PASSWORD,
        ClientMetadata={"gate": "refuse"},
    ))
    assert held == ("UserLambdaValidationException",
                    f"PreSignUp failed with error {_HOLD_REASON}."), (
        f"a pre sign-up trigger that raises should refuse SignUp, got {held!r}"
    )
    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=newcomer))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"a sign-up the trigger refused must create no user, AdminGetUser gave {absent!r}"
    )

    # The taken username with the refusing metadata: the trigger is invoked and its error wins.
    both = _refusal(lambda: idp.sign_up(
        ClientId=client_id, Username=owner, Password=_SECOND_PASSWORD,
        UserAttributes=[{"Name": "name", "Value": "Second Claimant"}],
        ClientMetadata={"gate": "refuse"},
    ))
    assert both == ("UserLambdaValidationException",
                    f"PreSignUp failed with error {_HOLD_REASON}."), (
        f"SignUp of a taken username should reach the refusing trigger first, got {both!r}"
    )
    taken = _refusal(lambda: idp.sign_up(
        ClientId=client_id, Username=owner, Password=_SECOND_PASSWORD,
        UserAttributes=[{"Name": "name", "Value": "Second Claimant"}],
    ))
    assert taken == ("UsernameExistsException", "User already exists"), (
        f"SignUp of a taken username gave {taken!r}"
    )

    user = idp.admin_get_user(UserPoolId=pool_id, Username=owner)
    attrs = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    assert user["UserStatus"] == "CONFIRMED", (
        f"the original account should stay CONFIRMED, got {user['UserStatus']!r}"
    )
    assert attrs.get("name") == "First Holder", (
        f"a refused SignUp must not overwrite the account's name, it reads {attrs.get('name')!r}"
    )

    tokens = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": owner, "PASSWORD": _FIRST_PASSWORD},
    )["AuthenticationResult"]
    assert tokens.get("AccessToken"), f"the original password should sign in, got {tokens!r}"
    wrong = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": owner, "PASSWORD": _SECOND_PASSWORD},
    ))
    assert wrong == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the refused sign-up's password must not sign in, got {wrong!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
