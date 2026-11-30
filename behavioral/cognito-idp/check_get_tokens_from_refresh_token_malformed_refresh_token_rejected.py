"""get-tokens-from-refresh-token-malformed-refresh-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-tokens-from-refresh-token-malformed-refresh-token-rejected"
GROUP = "tokens"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted; response keys {sorted(out)!r}")


def _drop_pool(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetTokensFromRefreshToken refuses a refresh token holding a character outside the token
    alphabet as malformed and a well-formed forged one as unauthorized; the issued refresh
    token still mints an access token that identifies its user.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-refresh-shape"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="refreshing-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = "richard-roe"
    secret_word = f"Pw-{ctx.unique_name('r')[-12:]}-Mv7!"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=member, Password=secret_word, Permanent=True
    )
    refresh = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret_word},
    )["AuthenticationResult"]["RefreshToken"]

    # '!' is outside the token alphabet: the request fails validation, before any lookup.
    bad_shape = _refusal(
        lambda: idp.get_tokens_from_refresh_token(RefreshToken=refresh + "!", ClientId=app_id)
    )
    assert bad_shape == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'refreshToken' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [A-Za-z0-9-_=.]+",
    ), f"a refresh token with '!' appended was refused with {bad_shape!r}"

    forged = _refusal(
        lambda: idp.get_tokens_from_refresh_token(RefreshToken="forged.refresh.value",
                                                  ClientId=app_id)
    )
    assert forged == ("NotAuthorizedException", "Invalid Refresh Token"), (
        f"a well-formed forged refresh token was refused with {forged!r}"
    )

    minted = idp.get_tokens_from_refresh_token(RefreshToken=refresh, ClientId=app_id)
    access = minted["AuthenticationResult"]["AccessToken"]
    who = idp.get_user(AccessToken=access)
    assert who["Username"] == member, (
        f"the access token minted from the refresh token belongs to {who['Username']!r}, "
        f"expected {member!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
