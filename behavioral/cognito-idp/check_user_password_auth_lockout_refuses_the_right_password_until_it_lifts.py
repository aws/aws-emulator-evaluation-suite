"""user-password-auth-lockout-refuses-the-right-password-until-it-lifts."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-password-auth-lockout-refuses-the-right-password-until-it-lifts"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_GOOD = "Orchid-Vault-52!tide"
_BAD = "Orchid-Vault-52!tidal"
_INCORRECT = ("NotAuthorizedException", "Incorrect username or password.")
_LOCKED = ("NotAuthorizedException", "Password attempts exceeded")


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(out)!r}")


def _lock_out(fail, budget_s: float) -> list[tuple[str, str]]:
    """Repeat the wrong sign-in ``fail`` until a lockout still holds 5 s after the last counted
    failure, so the right password is tried well inside it; raise past the budget.
    """
    deadline = time.monotonic() + budget_s
    counted_at = time.monotonic()
    answers: list[tuple[str, str]] = []
    while True:
        got = _refused(fail)
        answers.append(got)
        if got == _INCORRECT:
            counted_at = time.monotonic()
        elif got != _LOCKED:
            raise AssertionError(f"a wrong password answered {got!r}; answers so far {answers!r}")
        elif time.monotonic() - counted_at >= 5:
            return answers
        if time.monotonic() > deadline:
            raise AssertionError(f"no lockout held 5 s in {budget_s}s: {answers!r}")
        if got == _LOCKED:
            # Attempts made while locked out do not count, so wait the lockout out.
            time.sleep(1)

def _drop(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


# timing:real-time — cooldown: 15 s https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow-things-to-know.html
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Repeated wrong USER_PASSWORD_AUTH passwords lock the user out: the right password is refused
    with 'Password attempts exceeded' while a sibling user and a refresh token still work, and once
    the lockout lifts the right password signs in and resets the count.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow-things-to-know.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-lockout-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda pid=pool_id: idp.delete_user_pool(UserPoolId=pid),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="lockout-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    for name in ("held-user", "free-user"):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_GOOD,
                                    Permanent=True)

    def sign_in(name: str, password: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )["AuthenticationResult"]

    before = sign_in("held-user", _GOOD)
    assert before.get("RefreshToken"), f"the first sign-in returned only {sorted(before)!r}"

    answers = _lock_out(lambda: sign_in("held-user", _BAD), min(120.0, (ctx.time_left() or 900.0) / 3))
    assert answers[0] == _INCORRECT, f"the first wrong password answered {answers[0]!r}"

    held = _refused(lambda: sign_in("held-user", _GOOD))
    assert held == _LOCKED, f"the right password during the lockout answered {held!r}"

    other = sign_in("free-user", _GOOD)
    who = idp.get_user(AccessToken=other["AccessToken"])["Username"]
    assert who == "free-user", f"the sibling user's token resolves to {who!r}"

    renewed = idp.initiate_auth(
        ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": before["RefreshToken"]},
    )["AuthenticationResult"]
    who = idp.get_user(AccessToken=renewed["AccessToken"])["Username"]
    assert who == "held-user", f"the refresh during the lockout resolves to {who!r}"

    after, waiting = None, []
    for _ in range(20):
        try:
            after = sign_in("held-user", _GOOD)
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if got != _LOCKED:
                raise AssertionError(f"the right password answered {got!r} while waiting")
            waiting.append(got)
            time.sleep(2)
    assert after is not None, f"the lockout never lifted; {len(waiting)} refusals"
    who = idp.get_user(AccessToken=after["AccessToken"])["Username"]
    assert who == "held-user", f"the post-lockout token resolves to {who!r}"

    # A successful sign-in resets the count: one more wrong password is only incorrect.
    reset = _refused(lambda: sign_in("held-user", _BAD))
    assert reset == _INCORRECT, f"a wrong password after the reset answered {reset!r}"
    again = sign_in("held-user", _GOOD)
    assert again.get("AccessToken"), f"the sign-in after the reset returned {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
