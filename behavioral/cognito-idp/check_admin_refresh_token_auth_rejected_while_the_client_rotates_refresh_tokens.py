"""admin-refresh-token-auth-rejected-while-the-client-rotates-refresh-tokens."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-refresh-token-auth-rejected-while-the-client-rotates-refresh-tokens"
GROUP = "refresh-token-rotation"
SERVICES = ["cognito-idp"]

_SECRET = "Copper-Meadow-71!rk"
_LEGACY_FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
_ROTATING_FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


def _gone(undo, *missing: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _who(idp, access_token: str) -> str:
    return idp.get_user(AccessToken=access_token)["Username"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminInitiateAuth REFRESH_TOKEN_AUTH is refused with UnsupportedOperationException and its exact
    message once the app client rotates refresh tokens, and the same refresh token is accepted again
    after rotation is turned off: the refusal follows the client's setting, not the token."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rotadmin-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_name = ctx.unique_name("sim2real-rotadmin-app-")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=client_name, ExplicitAuthFlows=_LEGACY_FLOWS
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _gone(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    user = ctx.unique_name("sim2real-rotadmin-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _gone(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user), "UserNotFoundException")
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET, Permanent=True)

    refresh_token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
    )["AuthenticationResult"]["RefreshToken"]

    def refresh():
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": refresh_token},
        )

    # Positive control: without rotation the admin refresh flow redeems the token.
    first = refresh()["AuthenticationResult"]
    assert _who(idp, first["AccessToken"]) == user, "the refreshed access token named another user"

    # AWS refuses rotation beside ALLOW_REFRESH_TOKEN_AUTH, so the flow is dropped first, with
    # rotation still off: the admin refresh flow keeps redeeming the token without it.
    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ClientName=client_name, ExplicitAuthFlows=_ROTATING_FLOWS
    )
    flows = sorted(
        idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"].get(
            "ExplicitAuthFlows", []
        )
    )
    assert flows == _ROTATING_FLOWS, f"the client reads back ExplicitAuthFlows {flows!r}"
    second = refresh()["AuthenticationResult"]
    assert _who(idp, second["AccessToken"]) == user, "the token refreshed without the flow named another user"

    # Break exactly one thing: rotation on, the flows as they are.
    idp.update_user_pool_client(
        UserPoolId=pool_id,
        ClientId=client_id,
        ClientName=client_name,
        ExplicitAuthFlows=_ROTATING_FLOWS,
        RefreshTokenRotation={"Feature": "ENABLED", "RetryGracePeriodSeconds": 0},
    )
    stored = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    rotation = (stored.get("RefreshTokenRotation") or {}).get("Feature")
    assert rotation == "ENABLED", f"the client reads back RefreshTokenRotation {rotation!r}"

    got = _refusal(refresh)
    expected = ("UnsupportedOperationException", "This API does not support refresh token rotation")
    assert got == expected, f"REFRESH_TOKEN_AUTH on a rotating client answered {got!r}, expected {expected!r}"

    # Restore: rotation off, the flows unchanged; the very same token refreshes again.
    idp.update_user_pool_client(
        UserPoolId=pool_id,
        ClientId=client_id,
        ClientName=client_name,
        ExplicitAuthFlows=_ROTATING_FLOWS,
        RefreshTokenRotation={"Feature": "DISABLED"},
    )
    again = refresh()["AuthenticationResult"]
    assert _who(idp, again["AccessToken"]) == user, "the token refreshed after restore named another user"
    assert "RefreshToken" not in again, (
        "a non-rotating admin refresh returned a new refresh token, which only rotation issues"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
