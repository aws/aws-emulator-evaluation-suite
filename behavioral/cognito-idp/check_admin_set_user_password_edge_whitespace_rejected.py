"""admin-set-user-password-edge-whitespace-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-set-user-password-edge-whitespace-rejected"
GROUP = "passwords"
SERVICES = ["cognito-idp"]

# Whitespace inside the password is legal; only leading or trailing whitespace is refused.
_INNER_SPACE = "Zt6!mRq2 Hw"
_PATTERN_REFUSAL = (
    "InvalidParameterException",
    "1 validation error detected: Value at 'password' failed to satisfy constraint: "
    r"Member must satisfy regular expression pattern: ^[\S]+.*[\S]+$",
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quietly_gone(undo, *gone_codes: str):
    """A cleanup that tolerates only ``gone_codes`` and raises on any other error."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A password with leading or trailing whitespace is refused and the old password still signs
    in, while one with an inner space is accepted and only that exact string signs in.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pw-ws-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_quietly_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                 "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="password-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = "paulo.santos"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException"))

    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_INNER_SPACE, Permanent=True)
    tokens = _sign_in(idp, pool_id, client_id, username, _INNER_SPACE)["AuthenticationResult"]
    assert tokens.get("AccessToken"), "the inner-space password did not yield an access token"

    squeezed = _refusal(lambda: _sign_in(
        idp, pool_id, client_id, username, _INNER_SPACE.replace(" ", "")))
    assert squeezed == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the space removed answered {squeezed!r}"
    )

    for label, candidate in (("leading", " Yk3@pNs8Lb"), ("trailing", "Yk3@pNs8Lb ")):
        got = _refusal(lambda candidate=candidate: idp.admin_set_user_password(
            UserPoolId=pool_id, Username=username, Password=candidate, Permanent=True))
        assert got == _PATTERN_REFUSAL, (
            f"a password with {label} whitespace answered {got!r}, want {_PATTERN_REFUSAL!r}"
        )
        refused_in = _refusal(lambda candidate=candidate: _sign_in(
            idp, pool_id, client_id, username, candidate.strip()))
        assert refused_in == ("NotAuthorizedException", "Incorrect username or password."), (
            f"the refused {label}-whitespace password, trimmed, signed in or answered "
            f"{refused_in!r}"
        )

    again = _sign_in(idp, pool_id, client_id, username, _INNER_SPACE)["AuthenticationResult"]
    assert again.get("AccessToken"), "the inner-space password stopped working after the refusals"
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", f"the user's status is {status!r}, want 'CONFIRMED'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
