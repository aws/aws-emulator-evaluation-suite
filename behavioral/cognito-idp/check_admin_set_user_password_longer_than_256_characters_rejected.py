"""admin-set-user-password-longer-than-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-set-user-password-longer-than-256-characters-rejected"
GROUP = "password-bounds"
SERVICES = ["cognito-idp"]

# Satisfies every complexity rule of the policy below; padded to the length under test.
_STEM = "Kq7#mZ"


def _secret_of_length(n: int) -> str:
    return _STEM + "w" * (n - len(_STEM))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """AdminSetUserPassword takes a 256-character password, which then signs the user in, and
    refuses a 257-character one with InvalidParameterException, leaving the old password in force.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwlen-"),
        UserPoolTier="LITE",
        Policies={"PasswordPolicy": {
            "MinimumLength": 8, "RequireUppercase": True, "RequireLowercase": True,
            "RequireNumbers": True, "RequireSymbols": True,
        }},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                         "ResourceNotFoundException"))

    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-pwlen-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(lambda p=pool, a=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=a),
                         "ResourceNotFoundException"))

    who = ctx.unique_name("sim2real-pwlen-u-")
    idp.admin_create_user(UserPoolId=pool, Username=who, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(lambda p=pool, u=who: idp.admin_delete_user(UserPoolId=p, Username=u),
                         "UserNotFoundException", "ResourceNotFoundException"))

    def sign_in(secret: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": who, "PASSWORD": secret},
        )

    at_limit = _secret_of_length(256)
    over_limit = _secret_of_length(257)

    idp.admin_set_user_password(UserPoolId=pool, Username=who, Password=at_limit, Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool, Username=who)["UserStatus"]
    assert status == "CONFIRMED", f"a permanent 256-character password left the user {status!r}"
    tokens = sign_in(at_limit)
    assert "ChallengeName" not in tokens and tokens["AuthenticationResult"]["AccessToken"], (
        f"the 256-character password did not sign in cleanly: keys {sorted(tokens)!r}"
    )

    got = _refusal(lambda: idp.admin_set_user_password(
        UserPoolId=pool, Username=who, Password=over_limit, Permanent=True))
    assert got == ("InvalidParameterException",
                   "1 validation error detected: Value at 'password' failed to satisfy constraint: "
                   "Member must have length less than or equal to 256"), (
        f"a 257-character password was answered with {got!r}"
    )

    refused = _refusal(lambda: sign_in(over_limit))
    assert refused == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the refused 257-character password gave {refused!r}"
    )
    still = sign_in(at_limit)
    assert still["AuthenticationResult"]["AccessToken"], (
        f"the 256-character password stopped working after the refused change: {sorted(still)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
