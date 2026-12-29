"""admin-respond-to-select-challenge-without-session-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-select-challenge-without-session-rejected"
GROUP = "choice-based-sign-in"
SERVICES = ["cognito-idp"]

_REFUSAL = ("InvalidParameterException", "Missing required parameter Session")


def _secret() -> str:
    return f"Sx7&{secrets.token_hex(12)}"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


def _delete_tolerating(undo, missing: str):
    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return _do


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AdminRespondToAuthChallenge answering SELECT_CHALLENGE without the Session of the sign-in
    that issued it is refused with InvalidParameterException and issues no tokens; the same answer
    carrying that Session then signs the user in.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminRespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-nosess-pool-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_delete_tolerating(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                      "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-nosess-app-"),
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member, secret = ctx.unique_name("sim2real-nosess-u-"), _secret()
    idp.admin_create_user(UserPoolId=pool, Username=member, MessageAction="SUPPRESS",
                          TemporaryPassword=_secret())
    idp.admin_set_user_password(UserPoolId=pool, Username=member, Password=secret, Permanent=True)

    opened = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=app, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": member},
    )
    assert opened.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"USER_AUTH with a username alone should return SELECT_CHALLENGE, got {opened.get('ChallengeName')!r}"
    )
    session = opened.get("Session") or ""
    assert 20 <= len(session) <= 4096, f"SELECT_CHALLENGE Session length {len(session)} is outside 20..4096"

    answer = {"USERNAME": member, "ANSWER": "PASSWORD", "PASSWORD": secret}
    got = _refusal(lambda: idp.admin_respond_to_auth_challenge(
        UserPoolId=pool, ClientId=app, ChallengeName="SELECT_CHALLENGE", ChallengeResponses=answer,
    ))
    assert got == _REFUSAL, f"answering without a Session returned {got!r}, expected {_REFUSAL!r}"

    signed_in = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool, ClientId=app, ChallengeName="SELECT_CHALLENGE", Session=session,
        ChallengeResponses=answer,
    )
    token = (signed_in.get("AuthenticationResult") or {}).get("AccessToken")
    assert token, f"the identical answer with its Session issued no tokens: keys={sorted(signed_in)!r}"
    owner = idp.get_user(AccessToken=token)["Username"]
    assert owner == member, f"the issued access token belongs to {owner!r}, expected {member!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
