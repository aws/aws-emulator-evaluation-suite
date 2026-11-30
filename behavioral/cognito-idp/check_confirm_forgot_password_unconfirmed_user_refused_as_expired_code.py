"""confirm-forgot-password-unconfirmed-user-refused-as-expired-code."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-forgot-password-unconfirmed-user-refused-as-expired-code"
GROUP = "overly-permissive"
SERVICES = ["cognito-idp"]

_ORIGINAL = "Tx4#harbor-Quill19"
_REPLACEMENT = "Mz8%cobalt-Ferry63"
_GUESSED_CODE = "482913"
_NO_CODE = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
_CLIENT_ID = re.compile(r"^[a-z0-9]{20,}$")
_JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(call, *gone):
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ConfirmForgotPassword with no code issued answers ExpiredCodeException for an unconfirmed user
    as for a confirmed one, before any confirmation test, and sets no password and confirms nobody.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ConfirmForgotPassword.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cfp-unconf-"),
        UserPoolTags={"sim2real": "confirm-forgot-password-unconfirmed"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _drop(lambda: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"the new pool id is not the Region followed by '_' and alphanumerics: length {len(pool_id)}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-cfp-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        lambda c=client_id: _drop(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c), "ResourceNotFoundException"
        )
    )
    assert _CLIENT_ID.fullmatch(client_id), (
        f"the new app client id is not 20 or more lowercase alphanumerics: length {len(client_id)}"
    )

    pending = ctx.unique_name("sim2real-behav-cfp-pend-")
    idp.sign_up(ClientId=client_id, Username=pending, Password=_ORIGINAL)
    ctx.on_cleanup(
        lambda u=pending: _drop(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=u), "UserNotFoundException")
    )

    confirmed = ctx.unique_name("sim2real-behav-cfp-done-")
    idp.sign_up(ClientId=client_id, Username=confirmed, Password=_ORIGINAL)
    ctx.on_cleanup(
        lambda u=confirmed: _drop(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=u), "UserNotFoundException")
    )
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=confirmed)

    # A confirmed twin with no code issued fixes what the code test alone answers.
    twin = _refusal(
        lambda: idp.confirm_forgot_password(
            ClientId=client_id, Username=confirmed, ConfirmationCode=_GUESSED_CODE, Password=_REPLACEMENT
        )
    )
    assert twin == _NO_CODE, (
        f"the confirmed user's ConfirmForgotPassword answered {twin!r}"
    )

    refused = _refusal(
        lambda: idp.confirm_forgot_password(
            ClientId=client_id, Username=pending, ConfirmationCode=_GUESSED_CODE, Password=_REPLACEMENT
        )
    )
    assert refused == _NO_CODE, (
        f"ConfirmForgotPassword for an unconfirmed user with no code issued answered {refused!r}"
    )

    status = idp.admin_get_user(UserPoolId=pool_id, Username=pending)["UserStatus"]
    assert status == "UNCONFIRMED", f"the refused reset moved the user to {status!r}"

    unconfirmed_sign_in = _refusal(
        lambda: idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": pending, "PASSWORD": _ORIGINAL},
        )
    )
    assert unconfirmed_sign_in == ("UserNotConfirmedException", "User is not confirmed."), (
        f"sign-in by the still unconfirmed user answered {unconfirmed_sign_in!r}"
    )

    # Once confirmed, the replacement password is refused and the original one signs in.
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=pending)
    replaced = _refusal(
        lambda: idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": pending, "PASSWORD": _REPLACEMENT},
        )
    )
    assert replaced == ("NotAuthorizedException", "Incorrect username or password."), (
        f"sign-in with the password the refused reset carried answered {replaced!r}"
    )
    tokens = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": pending, "PASSWORD": _ORIGINAL},
    )["AuthenticationResult"]
    assert _JWT.fullmatch(tokens.get("AccessToken") or ""), (
        f"the confirmed user's sign-in returned no JWT access token: {sorted(tokens)!r}"
    )
    assert tokens.get("TokenType") == "Bearer", f"the sign-in answered TokenType {tokens.get('TokenType')!r}"
    expires = tokens.get("ExpiresIn")
    assert isinstance(expires, int) and expires > 0, f"the sign-in answered ExpiresIn {expires!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
