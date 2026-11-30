"""user-auth-select-challenge-wrong-password-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-select-challenge-wrong-password-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]


def _refused(fn) -> tuple[str, str]:
    """The refusal ``fn`` meets as (code, message); a success raises."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call answered {got!r}")


def _quietly_gone(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException",
                                                     "UserNotFoundException"):
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In choice-based USER_AUTH sign-in, answering SELECT_CHALLENGE with PASSWORD and a wrong
    password is refused with NotAuthorizedException, the refusal itself showing no tokens were
    issued, while the same selection with the real password issues tokens that identify the user."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uauth-pw-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_quietly_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id)))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="choice-app",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app)))

    login = ctx.unique_name("chooser-")
    real = ctx.unique_name("Ua-") + "Kk4$"
    idp.admin_create_user(UserPoolId=pool_id, Username=login, MessageAction="SUPPRESS")
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=login)))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=login, Password=real, Permanent=True)

    def offer():
        started = idp.initiate_auth(
            ClientId=app, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": login})
        assert started.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH with only USERNAME answered {started.get('ChallengeName')!r}"
        )
        assert "PASSWORD" in started.get("AvailableChallenges", []), (
            f"PASSWORD is not offered: {started.get('AvailableChallenges')!r}"
        )
        return started["Session"]

    def choose_password(session, password):
        return idp.respond_to_auth_challenge(
            ClientId=app, ChallengeName="SELECT_CHALLENGE", Session=session,
            ChallengeResponses={"USERNAME": login, "ANSWER": "PASSWORD", "PASSWORD": password},
        )

    code, message = _refused(lambda: choose_password(offer(), real + "x"))
    assert (code, message) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a wrong password in the SELECT_CHALLENGE answer met {code!r} {message!r}"
    )

    granted = choose_password(offer(), real)
    tokens = granted.get("AuthenticationResult") or {}
    assert {"AccessToken", "IdToken", "RefreshToken"} <= set(tokens), (
        f"the real password in the SELECT_CHALLENGE answer returned {sorted(granted)!r}"
    )
    who = idp.get_user(AccessToken=tokens["AccessToken"])
    assert who["Username"] == login, f"the issued token names {who['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
