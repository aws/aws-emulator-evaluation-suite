"""unconfirmed-sign-up-gets-no-token-until-confirmed."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unconfirmed-sign-up-gets-no-token-until-confirmed"
GROUP = "sign-up-confirmation"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"


def _refusal(fn):
    """The (code, message) the call fails with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *codes: str):
    """A cleanup that runs undo() and treats only the named not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A self-registered user stays UNCONFIRMED and sign-in refuses it with UserNotConfirmedException,
    so no access token exists for attribute verification; once confirmed the same sign-in succeeds
    and VerifyUserAttribute grades the code."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-signup-gate-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the user pool id {pool_id!r} is not the run's Region, an underscore and an alphanumeric suffix"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-signup-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(r"[0-9a-z]{26}", client_id), f"the app client id is shaped {client_id!r}"

    user = ctx.unique_name("joiner-")
    password = f"Pw-{ctx.unique_name('')}-Q9"
    signed = idp.sign_up(
        ClientId=client_id,
        Username=user,
        Password=password,
        UserAttributes=[{"Name": "email", "Value": _MAILBOX}],
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    assert signed["UserConfirmed"] is False, f"SignUp reported UserConfirmed={signed['UserConfirmed']!r}"

    def sign_in():
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )

    refused = _refusal(sign_in)
    assert refused == ("UserNotConfirmedException", "User is not confirmed."), (
        f"signing in as an unconfirmed user answered {refused!r}, "
        "expected ('UserNotConfirmedException', 'User is not confirmed.')"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "UNCONFIRMED", f"after the refused sign-in the user is {status!r}, expected 'UNCONFIRMED'"

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=user)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "CONFIRMED", f"after confirmation the user is {status!r}, expected 'CONFIRMED'"

    token = sign_in()["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=token)
    assert me["Username"] == user, f"the token belongs to {me['Username']!r}, expected {user!r}"

    wrong = _refusal(lambda: idp.verify_user_attribute(AccessToken=token, AttributeName="email", Code="000000"))
    assert wrong == ("ExpiredCodeException", "Invalid code provided, please request a code again."), (
        f"verifying email with a code never sent answered {wrong!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
