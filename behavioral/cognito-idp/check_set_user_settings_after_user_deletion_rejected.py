"""set-user-settings-after-user-deletion-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-settings-after-user-deletion-rejected"
GROUP = "rejection"
SERVICES = ["cognito-idp"]

_GONE = ("UserNotFoundException", "User does not exist.")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _discard(call, *missing):
    """A teardown running ``call``; only the listed not-found codes count as already gone."""

    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _member(idp, pool_id, client_id, name, secret):
    """Create a confirmed member of the pool and return its access token."""
    idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=secret, Permanent=True)
    signed_in = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": name, "PASSWORD": secret},
    )
    return signed_in["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SetUserSettings with a token whose user was deleted answers UserNotFoundException, while a
    second member's token keeps working; the old token does not carry over to a re-created name."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-settings-gone-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_discard(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    # MFAOptions writes are refused while pool MFA is OFF, so the pool allows optional TOTP MFA.
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="settings-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    secret = "Settings!Gone4ever"
    leaving_token = _member(idp, pool_id, client_id, "leaving-member", secret)
    staying_token = _member(idp, pool_id, client_id, "staying-member", secret)

    before = idp.set_user_settings(AccessToken=leaving_token, MFAOptions=[])
    assert before["ResponseMetadata"]["HTTPStatusCode"] == 200, f"control write answered {before!r}"

    idp.admin_delete_user(UserPoolId=pool_id, Username="leaving-member")

    got = _refusal(lambda: idp.set_user_settings(AccessToken=leaving_token, MFAOptions=[]))
    assert got == _GONE, f"SetUserSettings with the deleted user's token: expected {_GONE!r}, got {got!r}"
    read = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username="leaving-member"))
    assert read == _GONE, f"AdminGetUser of the deleted user: expected {_GONE!r}, got {read!r}"

    idp.set_user_settings(AccessToken=staying_token, MFAOptions=[])
    staying = idp.get_user(AccessToken=staying_token)
    assert staying["Username"] == "staying-member", f"the other member's token read {staying['Username']!r}"

    idp.admin_create_user(UserPoolId=pool_id, Username="leaving-member", MessageAction="SUPPRESS")
    stale = _refusal(lambda: idp.set_user_settings(AccessToken=leaving_token, MFAOptions=[]))
    expected_stale = ("NotAuthorizedException", "Invalid access token.")
    assert stale == expected_stale, (
        f"the deleted user's token against a re-created user of the same name: expected "
        f"{expected_stale!r}, got {stale!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
