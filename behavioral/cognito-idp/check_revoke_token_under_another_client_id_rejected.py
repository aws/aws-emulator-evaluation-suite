"""revoke-token-under-another-client-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoke-token-under-another-client-id-rejected"
GROUP = "token-revocation"
SERVICES = ["cognito-idp"]

_PASSWORD = "Revoke-Client-Probe-58"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(got)!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """RevokeToken naming a different app client of the same pool is refused and leaves the refresh
    token and its access token usable; the identical call with the issuing client revokes both.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-revxc-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    flows = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    issuer, stranger = (
        idp.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=ctx.unique_name(prefix),
            ExplicitAuthFlows=flows,
            EnableTokenRevocation=True,
        )["UserPoolClient"]["ClientId"]
        for prefix in ("sim2real-behav-revxc-a-", "sim2real-behav-revxc-b-")
    )
    username = ctx.unique_name("sim2real-behav-revxc-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )
    tokens = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=issuer,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    refresh, access = tokens["RefreshToken"], tokens["AccessToken"]

    def refresh_user() -> str:
        out = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=issuer,
            AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": refresh},
        )["AuthenticationResult"]
        return idp.get_user(AccessToken=out["AccessToken"])["Username"]

    got = _refusal(lambda: idp.revoke_token(Token=refresh, ClientId=stranger))
    expected = ("UnauthorizedException", "Invalid client or secret")
    assert got == expected, f"RevokeToken under the other client answered {got!r}, expected {expected!r}"

    who = idp.get_user(AccessToken=access)["Username"]
    assert who == username, f"the access token stopped resolving after a refused revoke: {who!r}"
    who = refresh_user()
    assert who == username, f"the refresh token stopped working after a refused revoke: {who!r}"

    idp.revoke_token(Token=refresh, ClientId=issuer)
    got = _refusal(lambda: idp.get_user(AccessToken=access))
    want = ("NotAuthorizedException", "Access Token has been revoked")
    assert got == want, f"GetUser after the revoke answered {got!r}, expected {want!r}"
    got = _refusal(refresh_user)
    want = ("NotAuthorizedException", "Refresh Token has been revoked")
    assert got == want, f"REFRESH_TOKEN_AUTH after the revoke answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
