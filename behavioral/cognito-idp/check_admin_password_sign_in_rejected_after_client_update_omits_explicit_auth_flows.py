"""admin-password-sign-in-rejected-after-client-update-omits-explicit-auth-flows."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-password-sign-in-rejected-after-client-update-omits-explicit-auth-flows"
GROUP = "client-auth-flows"
SERVICES = ["cognito-idp"]

_FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
_PASSWORD = "Flows-Reset-Check-42"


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
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """UpdateUserPoolClient without ExplicitAuthFlows clears the stored flows, so
    ADMIN_USER_PASSWORD_AUTH is refused while refresh still works; resending the flows restores it.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-flowreset-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_name = ctx.unique_name("sim2real-behav-flowreset-app-")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=client_name, ExplicitAuthFlows=_FLOWS
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-behav-flowreset-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    def sign_in():
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
        )

    first = sign_in()["AuthenticationResult"]
    who = idp.get_user(AccessToken=first["AccessToken"])["Username"]
    assert who == username, f"the first sign-in's token resolved {who!r}, expected the created user"

    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=client_id, ClientName=client_name)
    described = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)[
        "UserPoolClient"
    ]
    assert "ExplicitAuthFlows" not in described, (
        f"after an update omitting ExplicitAuthFlows the client still lists "
        f"{described.get('ExplicitAuthFlows')!r}, expected no stored flows"
    )

    got = _refusal(sign_in)
    expected = ("InvalidParameterException", "Auth flow not enabled for this client")
    assert got == expected, f"ADMIN_USER_PASSWORD_AUTH after the reset answered {got!r}, expected {expected!r}"

    # A client with no stored flows still serves refresh, so the earlier refresh token keeps working.
    refreshed = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first["RefreshToken"]},
    )["AuthenticationResult"]
    who = idp.get_user(AccessToken=refreshed["AccessToken"])["Username"]
    assert who == username, f"the refreshed token resolved {who!r}, expected the created user"

    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ClientName=client_name, ExplicitAuthFlows=_FLOWS
    )
    again = sign_in()["AuthenticationResult"]
    who = idp.get_user(AccessToken=again["AccessToken"])["Username"]
    assert who == username, f"the restored sign-in's token resolved {who!r}, expected the created user"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
