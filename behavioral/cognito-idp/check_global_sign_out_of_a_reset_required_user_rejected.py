"""global-sign-out-of-a-reset-required-user-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-sign-out-of-a-reset-required-user-rejected"
GROUP = "user-state"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"
_PASSWORD = "Wq4!mTz8-Kc2r"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GlobalSignOut with the token of a user whose password an admin reset is refused with
    PasswordResetRequiredException and revokes nothing; once the password is set again it succeeds.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GlobalSignOut.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-gso-reset-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="signout-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = "reader-a"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=user,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX}, {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)
    tokens = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    access, refresh = tokens["AccessToken"], tokens["RefreshToken"]

    # Positive control: the freshly issued token authorizes a user read.
    me = idp.get_user(AccessToken=access)["Username"]
    assert me == user, f"GetUser with the new token named {me!r}, expected {user!r}"

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=user)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after AdminResetUserPassword the user is {status!r}, not RESET_REQUIRED"

    got = _refusal(lambda: idp.global_sign_out(AccessToken=access))
    assert got == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"GlobalSignOut for a RESET_REQUIRED user answered {got!r}"
    )

    # Restore: an admin sets a permanent password, returning the user to CONFIRMED.
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "CONFIRMED", f"after AdminSetUserPassword(Permanent) the user is {status!r}, not CONFIRMED"

    # Effect absent: the refused sign-out revoked neither token.
    again = idp.get_user(AccessToken=access)["Username"]
    assert again == user, f"the original access token stopped working after a refused sign-out: {again!r}"
    renewed = idp.initiate_auth(
        ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH", AuthParameters={"REFRESH_TOKEN": refresh}
    )["AuthenticationResult"]
    assert renewed.get("AccessToken"), f"the refresh token issued no access token: {sorted(renewed)!r}"

    # The identical call now succeeds, and its revocation is visible on both tokens.
    idp.global_sign_out(AccessToken=access)
    revoked = _refusal(lambda: idp.get_user(AccessToken=access))
    assert revoked == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"GetUser after a successful GlobalSignOut answered {revoked!r}"
    )
    refused = _refusal(
        lambda: idp.initiate_auth(
            ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH", AuthParameters={"REFRESH_TOKEN": refresh}
        )
    )
    assert refused == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing after a successful GlobalSignOut answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
