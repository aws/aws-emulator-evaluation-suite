"""admin-password-failures-lock-out-the-public-password-flow-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-password-failures-lock-out-the-public-password-flow-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_GOOD = "Saffron-Kite-38%meadow"
_BAD = "Saffron-Kite-38%meadows"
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
    """Wrong passwords sent through the IAM-authorized ADMIN_USER_PASSWORD_AUTH flow count toward
    the same lockout as the public flow: InitiateAuth then refuses the right password with
    'Password attempts exceeded' until the lockout lifts.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow-things-to-know.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-admin-lock-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda pid=pool_id: idp.delete_user_pool(UserPoolId=pid),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="admin-lock-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "operator"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_GOOD,
                                Permanent=True)

    def admin_flow(password: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )

    def public_flow(password: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )

    control = admin_flow(_GOOD)["AuthenticationResult"]
    who = idp.get_user(AccessToken=control["AccessToken"])["Username"]
    assert who == user, f"the admin sign-in token resolves to {who!r}"

    answers = _lock_out(lambda: admin_flow(_BAD), min(120.0, (ctx.time_left() or 900.0) / 3))
    assert answers[0] == _INCORRECT, f"the first wrong password answered {answers[0]!r}"

    held = _refused(lambda: public_flow(_GOOD))
    assert held == _LOCKED, f"InitiateAuth with the right password answered {held!r}"

    signed, waiting = None, []
    for _ in range(20):
        try:
            signed = public_flow(_GOOD)["AuthenticationResult"]
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if got != _LOCKED:
                raise AssertionError(f"the right password answered {got!r} while waiting")
            waiting.append(got)
            time.sleep(2)
    assert signed is not None, f"the lockout never lifted; {len(waiting)} refusals"
    who = idp.get_user(AccessToken=signed["AccessToken"])["Username"]
    assert who == user, f"the post-lockout token resolves to {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
