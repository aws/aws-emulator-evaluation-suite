"""select-challenge-answer-naming-no-sign-in-factor-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-challenge-answer-naming-no-sign-in-factor-rejected"
GROUP = "choice-based-sign-in"
SERVICES = ["cognito-idp"]

_NOT_A_FACTOR = "SECURITY_QUESTION"
# the answers a SELECT_CHALLENGE response may name, in the order the refusal lists them
_SELECTABLE = ("PASSWORD", "PASSWORD_SRP", "SMS_OTP", "EMAIL_OTP", "WEB_AUTHN", "SOFTWARE_TOKEN_MFA")


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {sorted(answer)!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SELECT_CHALLENGE answer naming no sign-in factor at all is refused and issues no tokens,
    while its legal neighbour, the offered PASSWORD answer, completes choice-based sign-in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-choice-"), UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id)))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="choice-app",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)))

    member = ctx.unique_name("chooser-")
    secret = "Choice-" + secrets.token_hex(6) + "%"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member)))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=member, Password=secret, Permanent=True)

    def choose():
        opened = idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": member})
        assert opened.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH without a preference opened {opened.get('ChallengeName')!r}")
        return opened

    offer = choose()
    assert _NOT_A_FACTOR not in offer["AvailableChallenges"], (
        f"the pool offered {offer['AvailableChallenges']!r}")
    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_CHALLENGE", Session=offer["Session"],
        ChallengeResponses={"USERNAME": member, "ANSWER": _NOT_A_FACTOR}))
    assert got == (
        "InvalidParameterException",
        "The selected challenge must be one of the supported challenges. "
        f"[{', '.join(_SELECTABLE)}]",
    ), (
        f"answering SELECT_CHALLENGE with {_NOT_A_FACTOR!r} gave {got!r}")

    fresh = choose()
    assert "PASSWORD" in fresh["AvailableChallenges"], (
        f"PASSWORD is not among the offered challenges {fresh['AvailableChallenges']!r}")
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_CHALLENGE", Session=fresh["Session"],
        ChallengeResponses={"USERNAME": member, "ANSWER": "PASSWORD", "PASSWORD": secret})
    tokens = done.get("AuthenticationResult", {})
    assert "AccessToken" in tokens, f"the PASSWORD answer returned {sorted(done)!r}, not tokens"
    who = idp.get_user(AccessToken=tokens["AccessToken"])
    assert who["Username"] == member, f"the access token resolves to {who['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
