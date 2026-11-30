"""pre-sign-up-keeps-validation-data-and-client-metadata-apart."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-sign-up-keeps-validation-data-and-client-metadata-apart"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda"]

_SECRET = "Enrol-Path-19!z"

_ENROL_SOURCE = """
import os


def handler(event, context):
    request = event["request"]
    validation = request.get("validationData") or {}
    metadata = request.get("clientMetadata") or {}
    if validation.get("invite") == os.environ["INVITE"] and metadata.get("channel") == "mobile":
        event["response"]["autoConfirmUser"] = True
    return event
"""


def _bundle(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("enrol.py", source)
    return buf.getvalue()


def _ignore_absent(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _enrol_function(ctx, lam, iam, invite: str) -> str:
    role = ctx.unique_name("sim2real-xsvc-enrol-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-enrol-fn-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="enrol.handler",
                Code={"ZipFile": _bundle(_ENROL_SOURCE)}, Timeout=5,
                Environment={"Variables": {"INVITE": invite}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_ignore_absent(lambda: lam.delete_function(FunctionName=name),
                                  "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )
    return arn


def _attrs(pairs: dict) -> list:
    return [{"Name": k, "Value": v} for k, v in sorted(pairs.items())]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """SignUp hands ValidationData to the pre sign-up trigger as validationData and ClientMetadata
    as clientMetadata, never one as the other, so only the correctly routed sign-up auto-confirms.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-sign-up.html
    """
    cog = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    invite = ctx.unique_name("inv-")
    fn_arn = _enrol_function(ctx, lam, ctx.client("iam"), invite)

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-enrol-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_ignore_absent(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                                  "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="cognito-pre-sign-up", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreSignUp": fn_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="enrol-client",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    routed = ctx.unique_name("routed-")
    # The invoke permission settles eventually, and an unsettled one refuses the sign-up.
    for attempt in range(10):
        try:
            cog.sign_up(
                ClientId=client_id, Username=routed, Password=_SECRET,
                ValidationData=_attrs({"invite": invite}),
                ClientMetadata={"channel": "mobile"},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    swapped = ctx.unique_name("swapped-")
    cog.sign_up(
        ClientId=client_id, Username=swapped, Password=_SECRET,
        ValidationData=_attrs({"channel": "mobile"}),
        ClientMetadata={"invite": invite},
    )

    routed_user = cog.admin_get_user(UserPoolId=pool_id, Username=routed)
    assert routed_user["UserStatus"] == "CONFIRMED", (
        f"the sign-up whose values were routed as the trigger reads them is "
        f"{routed_user['UserStatus']!r}, not auto-confirmed"
    )
    names = {a["Name"] for a in routed_user["UserAttributes"]}
    assert not names & {"invite", "custom:invite"}, (
        f"ValidationData was stored as user attributes: {sorted(names)!r}"
    )
    swapped_user = cog.admin_get_user(UserPoolId=pool_id, Username=swapped)
    assert swapped_user["UserStatus"] == "UNCONFIRMED", (
        f"the sign-up with ValidationData and ClientMetadata swapped is "
        f"{swapped_user['UserStatus']!r}; the trigger must not see one as the other"
    )

    signed = cog.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": routed, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    me = cog.get_user(AccessToken=signed["AccessToken"])
    assert me["Username"] == routed, f"the auto-confirmed user's token resolved to {me!r}"

    try:
        cog.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": swapped, "PASSWORD": _SECRET},
        )
    except ClientError as exc:
        blocked = exc.response["Error"]
    else:
        raise AssertionError("the unconfirmed user signed in")
    assert blocked["Code"] == "UserNotConfirmedException", (
        f"the unconfirmed user's sign-in was refused with {blocked!r}"
    )
    assert blocked["Message"] == "User is not confirmed.", (
        f"the unconfirmed user's sign-in message was {blocked['Message']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
