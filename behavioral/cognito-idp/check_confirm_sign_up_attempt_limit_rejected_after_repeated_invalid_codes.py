"""confirm-sign-up-attempt-limit-rejected-after-repeated-invalid-codes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-sign-up-attempt-limit-rejected-after-repeated-invalid-codes"
GROUP = "sign-up-confirmation"
SERVICES = ["cognito-idp"]

_SECRET = "Qz7!long-Passphrase-42"
# Codes are six digits; a seven-digit guess can never be one AWS issued.
_GUESS = "0000000"
_GUESS_CAP = 10
_NO_LIVE_CODE = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
_ATTEMPTS_SPENT = (
    "CodeMismatchException",
    "Exceed max confirmation code attempts. Please resend confirmation code and retry.",
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _gone_ok(fn):
    """Cleanup that tolerates only the pool already being gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After repeated invalid ConfirmSignUp codes, AWS stops evaluating codes for that user and
    answers the attempt-limit refusal, leaving it UNCONFIRMED; another user's first guess is
    still evaluated, and an administrator can confirm the locked user, who can then sign in."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cfcap-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p)))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-cfcap-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    capped = ctx.unique_name("sim2real-behav-cfcap-a-")
    fresh = ctx.unique_name("sim2real-behav-cfcap-b-")
    for who in (capped, fresh):
        signed = idp.sign_up(ClientId=app, Username=who, Password=_SECRET)
        assert signed["UserConfirmed"] is False, f"sign-up confirmed {who!r} by itself"

    def guess(who):
        return _refusal(lambda: idp.confirm_sign_up(
            ClientId=app, Username=who, ConfirmationCode=_GUESS))

    first = guess(capped)
    assert first == _NO_LIVE_CODE, f"the first guess answered {first!r}"
    capped_answer = first
    for _ in range(_GUESS_CAP):
        capped_answer = guess(capped)
        if capped_answer != _NO_LIVE_CODE:
            break
    assert capped_answer == _ATTEMPTS_SPENT, (
        f"repeated guesses expected to end in {_ATTEMPTS_SPENT!r}, last answered {capped_answer!r}"
    )
    repeat = guess(capped)
    assert repeat == _ATTEMPTS_SPENT, f"the guess after the cap answered {repeat!r}"

    status = idp.admin_get_user(UserPoolId=pool_id, Username=capped)["UserStatus"]
    assert status == "UNCONFIRMED", f"capped user is {status!r}, expected UNCONFIRMED"
    signin = _refusal(lambda: idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": capped, "PASSWORD": _SECRET}))
    assert signin == ("UserNotConfirmedException", "User is not confirmed."), (
        f"capped user sign-in answered {signin!r}"
    )

    other = guess(fresh)
    assert other == _NO_LIVE_CODE, f"another user's first guess answered {other!r}"

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=capped)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=capped)["UserStatus"]
    assert status == "CONFIRMED", f"admin confirmation left the user {status!r}"
    tokens = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": capped, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    assert tokens.get("TokenType") == "Bearer", f"confirmed user sign-in gave {sorted(tokens)!r}"
    segments = tokens.get("AccessToken", "").split(".")
    assert len(segments) == 3 and all(segments), (
        f"access token is not a three-segment JWT: {len(segments)} segment(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
