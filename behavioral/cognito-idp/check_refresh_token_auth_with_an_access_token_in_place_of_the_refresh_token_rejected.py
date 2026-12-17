"""refresh-token-auth-with-an-access-token-in-place-of-the-refresh-token-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-auth-with-an-access-token-in-place-of-the-refresh-token-rejected"
GROUP = "token-refresh"
SERVICES = ["cognito-idp"]


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {sorted(answer)!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """REFRESH_TOKEN_AUTH refuses the user's own valid access token given as REFRESH_TOKEN, while
    the refresh token issued in the same sign-in, before and after the refusal, mints new tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-refresh-token.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rtswap-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id)))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="refreshing-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)))

    member = ctx.unique_name("renewer-")
    secret = "Renew-" + secrets.token_hex(6) + "&"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member)))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=member, Password=secret, Permanent=True)

    issued = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret})["AuthenticationResult"]
    access, refresh = issued["AccessToken"], issued["RefreshToken"]

    def renew(token: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": token})

    control = renew(refresh).get("AuthenticationResult", {})
    assert "AccessToken" in control, f"the issued refresh token minted {sorted(control)!r}"

    got = _refusal(lambda: renew(access))
    assert got == ("NotAuthorizedException", "Invalid Refresh Token"), (
        f"REFRESH_TOKEN_AUTH with the access token as REFRESH_TOKEN gave {got!r}")

    assert idp.get_user(AccessToken=access)["Username"] == member, (
        "the access token stopped resolving to the member after the refused refresh")
    again = renew(refresh).get("AuthenticationResult", {})
    assert "AccessToken" in again, (
        f"after the refusal the issued refresh token minted {sorted(again)!r}")
    who = idp.get_user(AccessToken=again["AccessToken"])
    assert who["Username"] == member, f"the refreshed access token resolves to {who['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
