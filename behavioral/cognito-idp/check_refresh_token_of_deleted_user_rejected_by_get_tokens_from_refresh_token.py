"""refresh-token-of-deleted-user-rejected-by-get-tokens-from-refresh-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-of-deleted-user-rejected-by-get-tokens-from-refresh-token"
GROUP = "tokens"
SERVICES = ["cognito-idp"]

_PASSWORD = "Rotate-Keys-7mQv3!"


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(out)!r}")


def _teardown(undo, *gone):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise
    return run_undo


def _refresh_token(cog, client_id, username):
    out = cog.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    return out["RefreshToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """After AdminDeleteUser, GetTokensFromRefreshToken with that user's refresh token fails with
    NotAuthorizedException saying the user was deleted, and issues nothing, while another
    user's refresh token on the same app client still returns new tokens.
    """
    cog = ctx.client("cognito-idp")

    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-refresh-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: cog.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-refresh-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    gone = ctx.unique_name("sim2real-leaver-")
    kept = ctx.unique_name("sim2real-stayer-")
    for name in (gone, kept):
        cog.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        cog.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_PASSWORD,
                                    Permanent=True)
    gone_token = _refresh_token(cog, client_id, gone)
    kept_token = _refresh_token(cog, client_id, kept)

    # Positive control: the token that is about to be orphaned refreshes while its user exists.
    fresh = cog.get_tokens_from_refresh_token(RefreshToken=gone_token, ClientId=client_id)
    assert "AccessToken" in fresh.get("AuthenticationResult", {}), (
        f"a live user's refresh token returned no access token: {sorted(fresh)!r}"
    )

    cog.admin_delete_user(UserPoolId=pool_id, Username=gone)
    lookup = _refusal(lambda: cog.admin_get_user(UserPoolId=pool_id, Username=gone))
    assert lookup == ("UserNotFoundException", "User does not exist."), (
        f"AdminGetUser for the deleted user answered {lookup!r}"
    )

    got = _refusal(lambda: cog.get_tokens_from_refresh_token(
        RefreshToken=gone_token, ClientId=client_id))
    assert got == ("NotAuthorizedException",
                   "The user has been deleted for the associated refresh token"), (
        f"a deleted user's refresh token answered {got!r}"
    )

    # The other user's token on the same client is unaffected by the deletion.
    still = cog.get_tokens_from_refresh_token(RefreshToken=kept_token, ClientId=client_id)
    assert "AccessToken" in still.get("AuthenticationResult", {}), (
        f"the remaining user's refresh token returned no access token: {sorted(still)!r}"
    )
    who = cog.get_user(AccessToken=still["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == kept, "the refreshed access token resolved to a different user than its owner"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
