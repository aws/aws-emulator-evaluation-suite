"""get-user-auth-factors-token-after-unconfirmed-signup-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-auth-factors-token-after-unconfirmed-signup-rejected"
GROUP = "auth-factors"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A token issued before its user was deleted and the name signed up again, unconfirmed,
    is refused by GetUserAuthFactors as unconfirmed; a token of the confirmed account reads them.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetUserAuthFactors.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-unconf-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="factors-reader",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "member-" + uuid.uuid4().hex[:8]
    first_secret = f"Qz7!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=first_secret, Permanent=True
    )
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": first_secret},
    )["AuthenticationResult"]["AccessToken"]

    factors = idp.get_user_auth_factors(AccessToken=token)
    assert factors["Username"] == username, f"auth factors named {factors['Username']!r}"

    idp.admin_delete_user(UserPoolId=pool_id, Username=username)
    second_secret = f"Wx4#{uuid.uuid4().hex}"
    idp.sign_up(ClientId=client_id, Username=username, Password=second_secret)

    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "UNCONFIRMED", f"the re-signed-up user is {status!r}, expected UNCONFIRMED"

    got = _refusal(lambda: idp.get_user_auth_factors(AccessToken=token))
    assert got == ("UserNotConfirmedException", "User is not confirmed."), (
        f"GetUserAuthFactors with the earlier token returned {got!r}"
    )
    sign_in = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": second_secret},
    ))
    assert sign_in == ("UserNotConfirmedException", "User is not confirmed."), (
        f"signing in as the unconfirmed user returned {sign_in!r}"
    )

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=username)
    fresh = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": second_secret},
    )["AuthenticationResult"]["AccessToken"]
    after = idp.get_user_auth_factors(AccessToken=fresh)
    assert after["Username"] == username, (
        f"a token of the confirmed account read auth factors for {after['Username']!r}"
    )
    stale = _refusal(lambda: idp.get_user_auth_factors(AccessToken=token))
    assert stale == ("NotAuthorizedException", "Invalid access token."), (
        f"the earlier token, after the new account was confirmed, returned {stale!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
