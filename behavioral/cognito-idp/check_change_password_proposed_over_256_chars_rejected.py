"""change-password-proposed-over-256-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-proposed-over-256-chars-rejected"
GROUP = "password-length-bound"
SERVICES = ["cognito-idp"]

_USER = "jane.doe"
_START_PASSWORD = "initialsecretvalue"
_AT_LIMIT = "k" * 256
_PAST_LIMIT = "k" * 257


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_gone(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the listed not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _sign_in(idp, pool_id, client_id, password):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _USER, "PASSWORD": password},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ChangePassword refuses a 257-character proposed password and keeps the old one usable,
    while a 256-character proposed password is accepted and becomes the sign-in password.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwlen-"),
        UserPoolTier="LITE",
        Policies={
            "PasswordPolicy": {
                "MinimumLength": 8,
                "RequireUppercase": False,
                "RequireLowercase": False,
                "RequireNumbers": False,
                "RequireSymbols": False,
            }
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _ignore_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="pwlen-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _ignore_gone(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    idp.admin_create_user(UserPoolId=pool_id, Username=_USER, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _ignore_gone(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=_USER),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=_USER, Password=_START_PASSWORD, Permanent=True
    )
    token = _sign_in(idp, pool_id, client_id, _START_PASSWORD)["AuthenticationResult"]["AccessToken"]

    got = _refusal(
        lambda: idp.change_password(
            PreviousPassword=_START_PASSWORD, ProposedPassword=_PAST_LIMIT, AccessToken=token
        )
    )
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'proposedPassword' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), (
        f"a 257-character ProposedPassword answered {got!r}"
    )

    still = _sign_in(idp, pool_id, client_id, _START_PASSWORD)
    assert "AccessToken" in still.get("AuthenticationResult", {}), (
        f"the original password stopped working after the refused change: {sorted(still)!r}"
    )
    got = _refusal(lambda: _sign_in(idp, pool_id, client_id, _PAST_LIMIT))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the refused 257-character password answered {got!r}"
    )

    idp.change_password(
        PreviousPassword=_START_PASSWORD, ProposedPassword=_AT_LIMIT, AccessToken=token
    )
    after = _sign_in(idp, pool_id, client_id, _AT_LIMIT)
    assert "AccessToken" in after.get("AuthenticationResult", {}), (
        f"the accepted 256-character password does not sign in: {sorted(after)!r}"
    )
    got = _refusal(lambda: _sign_in(idp, pool_id, client_id, _START_PASSWORD))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the replaced password still answered {got!r} instead of being refused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
