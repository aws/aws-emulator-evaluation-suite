"""user-auth-select-challenge-unoffered-answer-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-select-challenge-unoffered-answer-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]


def _answer_refused(fn) -> tuple[str, str]:
    """What a refused ``fn`` raised, as (code, message); a success fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the answer should have been refused but got {reply!r}")


def _undo_unless_missing(undo):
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
    """A SELECT_CHALLENGE answer naming EMAIL_OTP, a factor the pool's sign-in policy does not
    allow, is refused, the refusal itself showing no tokens were issued, while the offered PASSWORD
    answer in a fresh choice-based sign-in completes and issues tokens for the user."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uauth-pick-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo_unless_missing(lambda: idp.delete_user_pool(UserPoolId=pool_id)))
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="picker",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo_unless_missing(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id)))

    name = ctx.unique_name("picker-user-")
    phrase = ctx.unique_name("Pk-") + "Jj2%"
    idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
    ctx.on_cleanup(_undo_unless_missing(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=name)))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=phrase, Permanent=True)

    def choices():
        out = idp.initiate_auth(
            ClientId=app_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": name})
        assert out.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH with only USERNAME answered {out.get('ChallengeName')!r}"
        )
        return out

    offered = choices()
    assert "EMAIL_OTP" not in offered.get("AvailableChallenges", []), (
        f"EMAIL_OTP was offered by a PASSWORD-only pool: {offered.get('AvailableChallenges')!r}"
    )
    code, message = _answer_refused(lambda: idp.respond_to_auth_challenge(
        ClientId=app_id, ChallengeName="SELECT_CHALLENGE", Session=offered["Session"],
        ChallengeResponses={"USERNAME": name, "ANSWER": "EMAIL_OTP"},
    ))
    assert (code, message) == (
        "InvalidParameterException", "The selected challenge is not available."
    ), (
        f"an EMAIL_OTP answer the pool does not allow met {code!r} {message!r}"
    )

    fresh = choices()
    assert "PASSWORD" in fresh.get("AvailableChallenges", []), (
        f"PASSWORD is not offered: {fresh.get('AvailableChallenges')!r}"
    )
    done = idp.respond_to_auth_challenge(
        ClientId=app_id, ChallengeName="SELECT_CHALLENGE", Session=fresh["Session"],
        ChallengeResponses={"USERNAME": name, "ANSWER": "PASSWORD", "PASSWORD": phrase},
    )
    result = done.get("AuthenticationResult") or {}
    assert "AccessToken" in result, f"the offered PASSWORD answer returned {sorted(done)!r}"
    assert idp.get_user(AccessToken=result["AccessToken"])["Username"] == name, (
        "the issued token does not identify the user who signed in"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
