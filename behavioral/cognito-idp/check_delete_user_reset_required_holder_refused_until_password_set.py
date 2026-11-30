"""delete-user-reset-required-holder-refused-until-password-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-reset-required-holder-refused-until-password-set"
GROUP = "auth-state"
SERVICES = ["cognito-idp"]

_SECRET = "Qx7-mVt2-Lp9r"
_SIMULATOR = "success@simulator.amazonses.com"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(fn):
    """Return quietly when ``fn`` answers that the pool is gone; raise anything else."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _signed_in(cip, pool_id, client_id, username):
    """Create a confirmed user with a verified simulator mailbox and return its access token."""
    cip.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        TemporaryPassword=_SECRET,
        UserAttributes=[
            {"Name": "email", "Value": _SIMULATOR},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    cip.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True)
    auth = cip.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    return auth["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A signed-in user whose password an administrator reset cannot delete their own profile:
    DeleteUser answers PasswordResetRequiredException and the profile stays, while a peer's
    DeleteUser succeeds, and once a permanent password is set a fresh session deletes it."""
    cip = ctx.client("cognito-idp")

    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name("selfdel-"),
        DeletionProtection="INACTIVE",
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"purpose": "delete-user-reset-required"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _gone(lambda: cip.delete_user_pool(UserPoolId=pool_id)))

    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="selfdel-app",
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    peer_token = _signed_in(cip, pool_id, client_id, "peer-member")
    held_token = _signed_in(cip, pool_id, client_id, "held-member")

    # Positive control: a confirmed user's own token deletes their profile.
    cip.delete_user(AccessToken=peer_token)
    peer_after = _refusal(lambda: cip.admin_get_user(UserPoolId=pool_id, Username="peer-member"))
    assert peer_after == ("UserNotFoundException", "User does not exist."), (
        f"after the peer's DeleteUser, AdminGetUser should answer UserNotFoundException 'User does not exist.', "
        f"got {peer_after!r}"
    )

    cip.admin_reset_user_password(UserPoolId=pool_id, Username="held-member")
    status = cip.admin_get_user(UserPoolId=pool_id, Username="held-member")["UserStatus"]
    assert status == "RESET_REQUIRED", f"after AdminResetUserPassword the user status is {status!r}, expected RESET_REQUIRED"

    refused = _refusal(lambda: cip.delete_user(AccessToken=held_token))
    assert refused == ("PasswordResetRequiredException", "Password reset required for the user"), (
        "DeleteUser with the token of a RESET_REQUIRED user should answer PasswordResetRequiredException "
        f"'Password reset required for the user', got {refused!r}"
    )

    kept = cip.admin_get_user(UserPoolId=pool_id, Username="held-member")
    assert kept["UserStatus"] == "RESET_REQUIRED", (
        f"the refused DeleteUser left the user in status {kept['UserStatus']!r}, expected RESET_REQUIRED"
    )

    cip.admin_set_user_password(UserPoolId=pool_id, Username="held-member", Password=_SECRET, Permanent=True)
    fresh = cip.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "held-member", "PASSWORD": _SECRET},
    )["AuthenticationResult"]["AccessToken"]
    cip.delete_user(AccessToken=fresh)

    held_after = _refusal(lambda: cip.admin_get_user(UserPoolId=pool_id, Username="held-member"))
    assert held_after == ("UserNotFoundException", "User does not exist."), (
        "after the restored user's DeleteUser, AdminGetUser should answer UserNotFoundException "
        f"'User does not exist.', got {held_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
