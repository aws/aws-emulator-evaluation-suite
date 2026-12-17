"""select-challenge-password-failures-lock-out-every-password-flow."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-challenge-password-failures-lock-out-every-password-flow"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_GOOD = "Harbor-Lilac-73?stone"
_BAD = "Harbor-Lilac-73?stones"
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
    """Wrong PASSWORD answers to SELECT_CHALLENGE count toward the user's lockout, which then refuses
    USER_PASSWORD_AUTH too; another user still completes SELECT_CHALLENGE, and so does the held
    user once the lockout lifts, with tokens that resolve to that user.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow-things-to-know.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-choice-lock-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda pid=pool_id: idp.delete_user_pool(UserPoolId=pid),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="choice-lock-app",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    for name in ("chooser", "bystander"):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_GOOD,
                                    Permanent=True)

    def choose_password(name: str, password: str) -> dict:
        offer = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                                  AuthParameters={"USERNAME": name})
        assert offer.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH with only a username answered {offer.get('ChallengeName')!r}"
        )
        assert "PASSWORD" in offer["AvailableChallenges"], (
            f"SELECT_CHALLENGE offered {offer['AvailableChallenges']!r}"
        )
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="SELECT_CHALLENGE", Session=offer["Session"],
            ChallengeResponses={"USERNAME": name, "ANSWER": "PASSWORD", "PASSWORD": password},
        )

    def password_flow(name: str, password: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )

    answers = _lock_out(lambda: choose_password("chooser", _BAD),
                        min(120.0, (ctx.time_left() or 900.0) / 3))
    assert answers[0] == _INCORRECT, f"the first wrong password answered {answers[0]!r}"

    held = _refused(lambda: password_flow("chooser", _GOOD))
    assert held == _LOCKED, f"USER_PASSWORD_AUTH with the right password answered {held!r}"

    other = choose_password("bystander", _GOOD)
    assert "ChallengeName" not in other, f"the bystander got a further {other['ChallengeName']!r}"
    who = idp.get_user(AccessToken=other["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == "bystander", f"the bystander's token resolves to {who!r}"

    done, waiting = None, []
    for _ in range(14):
        try:
            done = choose_password("chooser", _GOOD)
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if got != _LOCKED:
                raise AssertionError(f"the right PASSWORD answer was refused with {got!r}")
            waiting.append(got)
            time.sleep(2)
    assert done is not None, f"the lockout never lifted; {len(waiting)} refusals"
    assert "ChallengeName" not in done, f"the PASSWORD answer led to {done['ChallengeName']!r}"
    result = done["AuthenticationResult"]
    assert result["TokenType"] == "Bearer", f"the token type was {result['TokenType']!r}"
    who = idp.get_user(AccessToken=result["AccessToken"])["Username"]
    assert who == "chooser", f"the SELECT_CHALLENGE token resolves to {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
