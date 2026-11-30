"""global-sign-out-access-token-outside-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-sign-out-access-token-outside-pattern-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

_PATTERN_REFUSAL = (
    "InvalidParameterException",
    "1 validation error detected: Value at 'accessToken' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [A-Za-z0-9-_=.]+",
)
_REVOKED = ("NotAuthorizedException", "Access Token has been revoked")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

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
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """GlobalSignOut refuses an access token holding a character outside [A-Za-z0-9-_=.] with
    InvalidParameterException and revokes nothing; the same token unaltered then signs the user out.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GlobalSignOut.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-gso-pattern-"),
        UserPoolTags={"sim2real": "global-sign-out-pattern"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sign-out-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-gso-user-")
    password = "Signout-Check-9z!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    tokens = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    access_token, refresh_token = tokens["AccessToken"], tokens["RefreshToken"]

    who = idp.get_user(AccessToken=access_token)["Username"]
    assert who == username, f"GetUser with the fresh access token named {who!r}, expected {username!r}"

    for bad in (access_token + "%", "not a token!"):
        got = _refusal(lambda t=bad: idp.global_sign_out(AccessToken=t))
        assert got == _PATTERN_REFUSAL, (
            f"GlobalSignOut with an access token outside the allowed alphabet answered {got!r}, "
            f"expected {_PATTERN_REFUSAL!r}"
        )

    still = idp.get_user(AccessToken=access_token)["Username"]
    assert still == username, f"after the refused sign-out GetUser named {still!r}, expected {username!r}"
    refreshed = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": refresh_token},
    )["AuthenticationResult"]
    assert refreshed.get("AccessToken"), (
        f"the refresh token stopped minting access tokens after a refused sign-out: {sorted(refreshed)!r}"
    )

    idp.global_sign_out(AccessToken=access_token)
    after = _refusal(lambda: idp.get_user(AccessToken=access_token))
    assert after == _REVOKED, f"GetUser after a successful GlobalSignOut answered {after!r}, expected {_REVOKED!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
