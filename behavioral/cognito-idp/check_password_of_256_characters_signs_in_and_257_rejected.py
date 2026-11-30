"""password-of-256-characters-signs-in-and-257-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-of-256-characters-signs-in-and-257-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _payload(jwt: str) -> dict:
    """The decoded claims segment of a compact JWT."""
    seg = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A permanent password of exactly 256 characters is stored whole and signs the user in;
    one of 257 characters is refused, and the stored 256-character password keeps working.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwlen-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-pwlen-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("sim2real-pwuser-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")

    longest = "Pw9!" + "k" * 252
    assert len(longest) == 256, f"built a {len(longest)}-character password, wanted 256"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=longest,
                                Permanent=True)

    def sign_in(password: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )

    tokens = sign_in(longest).get("AuthenticationResult") or {}
    assert "IdToken" in tokens, f"signing in with the 256-character password gave {tokens!r}"
    claims = _payload(tokens["IdToken"])
    assert claims.get("cognito:username") == user, (
        f"ID token cognito:username {claims.get('cognito:username')!r}, expected the user's name"
    )

    # The stored password was not truncated: its first 255 characters do not sign in.
    code, msg = _refusal(lambda: sign_in(longest[:255]))
    assert (code, msg) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a 255-character prefix of the password gave {(code, msg)!r}"
    )

    over = longest + "k"
    code, msg = _refusal(lambda: idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=over, Permanent=True))
    assert (code, msg) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'password' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), f"a 257-character password gave {(code, msg)!r}"

    # The refusal stored nothing: the 257-character value does not sign in, the old one still does.
    code, msg = _refusal(lambda: sign_in(over))
    assert (code, msg) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the refused 257-character password gave {(code, msg)!r}"
    )
    again = sign_in(longest).get("AuthenticationResult") or {}
    assert "AccessToken" in again, f"the 256-character password stopped working: {again!r}"
    user_info = idp.get_user(AccessToken=again["AccessToken"])
    assert user_info["Username"] == user, (
        f"GetUser with the fresh access token named {user_info['Username']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
