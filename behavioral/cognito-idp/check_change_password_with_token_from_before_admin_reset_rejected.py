"""change-password-with-token-from-before-admin-reset-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-with-token-from-before-admin-reset-rejected"
GROUP = "password-reset"
SERVICES = ["cognito-idp"]

_RESET_REQUIRED = ("PasswordResetRequiredException", "Password reset required for the user")
_WRONG_PASSWORD = ("NotAuthorizedException", "Incorrect username or password.")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _cleanup_pool(idp, pool_id):
    def delete() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return delete


def _sign_in(idp, pool_id, client_id, username, password):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )


def _status(idp, pool_id, username):
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An access token minted before AdminResetUserPassword cannot change the password while the user
    is RESET_REQUIRED, and the same token's ChangePassword works once an admin sets a password.
    """
    idp = ctx.client("cognito-idp")
    original, proposed = "Orig-Secret-41a!", "Next-Secret-83b!"

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-chpw-reset-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": "change-password-reset"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_cleanup_pool(idp, pool_id))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="reset-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "reset-subject"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": "success@simulator.amazonses.com"},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=original, Permanent=True)
    token = _sign_in(idp, pool_id, client_id, username, original)["AuthenticationResult"]["AccessToken"]

    me = idp.get_user(AccessToken=token)
    assert me["Username"] == username, f"GetUser with the fresh token named {me['Username']!r}"

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=username)
    assert _status(idp, pool_id, username) == "RESET_REQUIRED", "AdminResetUserPassword left the user unreset"

    got = _refusal(
        lambda: idp.change_password(AccessToken=token, PreviousPassword=original, ProposedPassword=proposed)
    )
    assert got == _RESET_REQUIRED, f"ChangePassword on a RESET_REQUIRED user answered {got!r}, not {_RESET_REQUIRED!r}"

    after = _status(idp, pool_id, username)
    assert after == "RESET_REQUIRED", f"the refused ChangePassword moved the user to {after!r}"

    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=original, Permanent=True)
    restored = _status(idp, pool_id, username)
    assert restored == "CONFIRMED", f"AdminSetUserPassword Permanent left the user {restored!r}"

    idp.change_password(AccessToken=token, PreviousPassword=original, ProposedPassword=proposed)

    fresh = _sign_in(idp, pool_id, client_id, username, proposed)
    assert "AccessToken" in fresh.get("AuthenticationResult", {}), (
        f"signing in with the changed password gave {sorted(fresh)!r}, not tokens"
    )
    stale = _refusal(lambda: _sign_in(idp, pool_id, client_id, username, original))
    assert stale == _WRONG_PASSWORD, f"signing in with the replaced password answered {stale!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
