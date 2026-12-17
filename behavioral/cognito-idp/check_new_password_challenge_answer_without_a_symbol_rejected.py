"""new-password-challenge-answer-without-a-symbol-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-challenge-answer-without-a-symbol-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

# Every value meets the length, case and digit rules; only the first lacks a symbol.
_TEMPORARY = "Tmp7-Start-Kx"
_NO_SYMBOL = "Fresh7Garden42"
_WITH_SYMBOL = "Fresh7Garden42#"
_NO_SYMBOL_REFUSAL = (
    "InvalidPasswordException",
    "Password does not conform to policy: Password must have symbol characters",
)
_BAD_CREDENTIALS = ("NotAuthorizedException", "Incorrect username or password.")


def _gone(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming its keys."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD_REQUIRED answer with no symbol, on a pool that requires one, is refused;
    the user stays FORCE_CHANGE_PASSWORD and the same session accepts the answer plus a symbol.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-npsym-"),
        Policies={"PasswordPolicy": {
            "MinimumLength": 10, "RequireUppercase": True, "RequireLowercase": True,
            "RequireNumbers": True, "RequireSymbols": True,
        }},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-npsym-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    user = ctx.unique_name("np-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, TemporaryPassword=_TEMPORARY, MessageAction="SUPPRESS"
    )
    ctx.on_cleanup(_gone(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
        "UserNotFoundException", "ResourceNotFoundException",
    ))

    def status() -> str:
        return idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]

    began = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _TEMPORARY},
    )
    assert began.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"signing in with the temporary password gave challenge {began.get('ChallengeName')!r}"
    )
    session = began["Session"]

    def answer(password: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=session,
            ChallengeResponses={"USERNAME": user, "NEW_PASSWORD": password},
        )

    got = _refused(lambda: answer(_NO_SYMBOL))
    assert got == _NO_SYMBOL_REFUSAL, f"an answer with no symbol gave {got!r}, expected {_NO_SYMBOL_REFUSAL!r}"
    assert status() == "FORCE_CHANGE_PASSWORD", f"after the refused answer the user is {status()!r}"

    done = answer(_WITH_SYMBOL)
    tokens = done.get("AuthenticationResult") or {}
    assert tokens.get("TokenType") == "Bearer", (
        f"the answer with a symbol returned {sorted(done)!r}, not an authentication result"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == user, f"the issued access token resolves to {me['Username']!r}"
    assert status() == "CONFIRMED", f"after the accepted answer the user is {status()!r}"

    again = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _WITH_SYMBOL},
    )
    assert "AuthenticationResult" in again, f"the accepted password signed in to {sorted(again)!r}"
    stale = _refused(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _NO_SYMBOL},
    ))
    assert stale == _BAD_CREDENTIALS, f"signing in with the refused password gave {stale!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
