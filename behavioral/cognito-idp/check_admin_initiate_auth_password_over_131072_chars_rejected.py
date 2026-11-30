"""admin-initiate-auth-password-over-131072-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-initiate-auth-password-over-131072-chars-rejected"
GROUP = "authentication"
SERVICES = ["cognito-idp"]

_BOUND = 131072
_PASSWORD = "Tn4$pXc9!eVb2rQm"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _guarded(undo, *gone: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An AuthParameters value of 131073 characters is refused before any credential check,
    one of 131072 reaches the password check, and the real password still signs in.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-authparam-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-authparam-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _guarded(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    username = ctx.unique_name("member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _guarded(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    def _sign_in(password: str):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )

    code, message = _refusal(lambda: _sign_in("x" * (_BOUND + 1)))
    expected = (
        "1 validation error detected: Value at 'authParameters' failed to satisfy constraint: "
        f"Map value must satisfy constraint: [Member must have length less than or equal to "
        f"{_BOUND}, Member must have length greater than or equal to 0]"
    )
    assert (code, message) == ("InvalidParameterException", expected), (
        f"a {_BOUND + 1}-character PASSWORD gave {code!r}: {message[:300]!r}"
    )

    code, message = _refusal(lambda: _sign_in("x" * _BOUND))
    assert (code, message) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a {_BOUND}-character wrong PASSWORD gave {code!r}: {message[:300]!r}"
    )

    tokens = _sign_in(_PASSWORD)["AuthenticationResult"]
    assert tokens.get("AccessToken") and tokens.get("TokenType") == "Bearer", (
        f"sign-in with the real password returned keys {sorted(tokens)!r}"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == username, "the access token resolved to a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
