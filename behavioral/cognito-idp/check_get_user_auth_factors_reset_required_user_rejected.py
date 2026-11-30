"""get-user-auth-factors-reset-required-user-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-auth-factors-reset-required-user-rejected"
GROUP = "user-state"
SERVICES = ["cognito-idp"]

_RESET_REQUIRED = ("PasswordResetRequiredException", "Password reset required for the user")


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _drop_pool(idp, pool_id):
    """Delete the user pool and everything in it; a pool already gone is fine."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _signed_in_user(idp, pool_id, client_id, username, password):
    """Create a confirmed user with a verified simulator mailbox and return its access token."""
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        TemporaryPassword=password,
        UserAttributes=[
            {"Name": "email", "Value": "success@simulator.amazonses.com"},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    return _sign_in(idp, pool_id, client_id, username, password)


def _sign_in(idp, pool_id, client_id, username, password):
    result = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    return result["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """After AdminResetUserPassword, GetUserAuthFactors refuses the user's earlier access token with
    PasswordResetRequiredException while another user keeps reading its factors; after a new
    permanent password that same token, and a new one, read the factors again."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-authfactors-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="factors-reader",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    password = f"Aa9!{uuid.uuid4().hex}"
    reset_name, steady_name = "reset-member", "steady-member"
    reset_token = _signed_in_user(idp, pool_id, client_id, reset_name, password)
    steady_token = _signed_in_user(idp, pool_id, client_id, steady_name, password)

    before = idp.get_user_auth_factors(AccessToken=reset_token)
    assert before["Username"] == reset_name, (
        f"GetUserAuthFactors before the reset named {before['Username']!r}, expected {reset_name!r}"
    )

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=reset_name)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=reset_name)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after AdminResetUserPassword the user status was {status!r}"

    got = _refusal(lambda: idp.get_user_auth_factors(AccessToken=reset_token))
    assert got == _RESET_REQUIRED, (
        f"GetUserAuthFactors for a user awaiting a password reset answered {got!r}, "
        f"expected {_RESET_REQUIRED!r}"
    )

    steady = idp.get_user_auth_factors(AccessToken=steady_token)
    assert steady["Username"] == steady_name, (
        f"the other user's GetUserAuthFactors named {steady['Username']!r}, expected {steady_name!r}"
    )

    new_password = f"Bb8#{uuid.uuid4().hex}"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=reset_name, Password=new_password, Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=reset_name)["UserStatus"]
    assert status == "CONFIRMED", f"after a new permanent password the user status was {status!r}"
    again = idp.get_user_auth_factors(AccessToken=reset_token)
    assert again["Username"] == reset_name, (
        f"GetUserAuthFactors with the token issued before the reset named {again['Username']!r} "
        f"once the new password was set, expected {reset_name!r}"
    )
    fresh_token = _sign_in(idp, pool_id, client_id, reset_name, new_password)
    after = idp.get_user_auth_factors(AccessToken=fresh_token)
    assert after["Username"] == reset_name, (
        f"GetUserAuthFactors after the new password named {after['Username']!r}, expected {reset_name!r}"
    )
    assert after["ConfiguredUserAuthFactors"] == before["ConfiguredUserAuthFactors"], (
        f"configured factors changed across the reset: {before['ConfiguredUserAuthFactors']!r} "
        f"before, {after['ConfiguredUserAuthFactors']!r} after"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
