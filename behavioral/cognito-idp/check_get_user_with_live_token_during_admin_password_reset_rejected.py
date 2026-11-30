"""get-user-with-live-token-during-admin-password-reset-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-with-live-token-during-admin-password-reset-rejected"
GROUP = "token-authorization"
SERVICES = ["cognito-idp"]

_RESET_MESSAGE = "Password reset required for the user"


def _code_and_message(op) -> tuple:
    """What ``op`` is refused with, as (code, message); an accepted call raises AssertionError."""
    try:
        reply = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {sorted(reply)!r}")


def _profile(reply: dict) -> dict:
    return {a["Name"]: a["Value"] for a in reply["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An access token issued before AdminResetUserPassword stops reading the profile while the reset
    is pending, and the same unexpired token reads it again once a permanent password is set.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetUser.html
    """
    cip = ctx.client("cognito-idp")
    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-getuser-reset-"),
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: cip.delete_user_pool(UserPoolId=p))
    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id, ClientName="profile-viewer",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        ReadAttributes=["email", "email_verified", "nickname"],
    )["UserPoolClient"]["ClientId"]
    member = "profile-reader"
    passphrase = f"Gu{secrets.token_hex(9)}+3K"
    cip.admin_create_user(
        UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS",
        # Account recovery needs a verified address; the SES mailbox simulator receives the code.
        UserAttributes=[{"Name": "email", "Value": "success@simulator.amazonses.com"},
                        {"Name": "email_verified", "Value": "true"},
                        {"Name": "nickname", "Value": "reader"}],
    )
    cip.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=passphrase, Permanent=True)
    token = cip.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": passphrase},
    )["AuthenticationResult"]["AccessToken"]

    first = cip.get_user(AccessToken=token)
    assert first["Username"] == member, f"GetUser named {first['Username']!r}, expected {member!r}"
    assert _profile(first).get("nickname") == "reader", f"profile before the reset: {_profile(first)!r}"

    cip.admin_reset_user_password(UserPoolId=pool_id, Username=member)
    state = cip.admin_get_user(UserPoolId=pool_id, Username=member)["UserStatus"]
    assert state == "RESET_REQUIRED", f"AdminResetUserPassword left the user {state!r}"

    refused = _code_and_message(lambda: cip.get_user(AccessToken=token))
    assert refused == ("PasswordResetRequiredException", _RESET_MESSAGE), (
        f"GetUser during the pending reset answered {refused!r}, "
        f"expected ('PasswordResetRequiredException', {_RESET_MESSAGE!r})"
    )
    sign_in = _code_and_message(lambda: cip.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": passphrase}))
    assert sign_in == ("PasswordResetRequiredException", _RESET_MESSAGE), (
        f"signing in during the pending reset answered {sign_in!r}"
    )

    cip.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=passphrase, Permanent=True)
    after = cip.get_user(AccessToken=token)
    assert after["Username"] == member, f"the restored token reads {after['Username']!r}, expected {member!r}"
    assert _profile(after) == _profile(first), (
        f"the profile changed across the reset: {sorted(_profile(after))!r} vs {sorted(_profile(first))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
