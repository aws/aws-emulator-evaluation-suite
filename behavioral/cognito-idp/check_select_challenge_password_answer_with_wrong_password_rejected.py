"""select-challenge-password-answer-with-wrong-password-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-challenge-password-answer-with-wrong-password-rejected"
GROUP = "choice-based-sign-in"
SERVICES = ["cognito-idp"]

_GOOD = "Hn4$tRw8!cXe2Lpq"
_BAD = "Hn4$tRw8!cXe2Lpz"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _select(idp, client_id: str, username: str) -> str:
    """USER_AUTH with only a username; asserts the choice list and returns the session."""
    resp = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                             AuthParameters={"USERNAME": username})
    assert resp.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"USER_AUTH with only USERNAME must offer SELECT_CHALLENGE, got {resp.get('ChallengeName')!r}"
    )
    offered = set(resp.get("AvailableChallenges") or [])
    assert offered == {"PASSWORD", "PASSWORD_SRP"}, (
        f"a password-only pool must offer PASSWORD and PASSWORD_SRP, got {sorted(offered)!r}"
    )
    return resp["Session"]


def _answer_password(idp, client_id: str, session: str, username: str, password: str):
    return idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="SELECT_CHALLENGE",
        Session=session,
        ChallengeResponses={"USERNAME": username, "ANSWER": "PASSWORD", "PASSWORD": password},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Answering SELECT_CHALLENGE with PASSWORD and a wrong password is refused without tokens,
    while the same answer with the right password completes sign-in for the same user.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-selchal-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
        Policies={
            "PasswordPolicy": {"MinimumLength": 8},
            "SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]},
        },
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-selchal-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-selchal-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
                          TemporaryPassword=_GOOD)
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_GOOD,
                                Permanent=True)

    session = _select(idp, client_id, username)
    got = _refusal(lambda: _answer_password(idp, client_id, session, username, _BAD))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a wrong password in the SELECT_CHALLENGE answer: expected NotAuthorizedException "
        f"'Incorrect username or password.', got {got!r}"
    )

    session = _select(idp, client_id, username)
    done = _answer_password(idp, client_id, session, username, _GOOD)
    result = done.get("AuthenticationResult") or {}
    assert result.get("AccessToken") and result.get("RefreshToken"), (
        f"the right password must issue tokens, response keys were {sorted(done)!r}"
    )
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == username, f"tokens belong to {me['Username']!r}, expected {username!r}"
    refreshed = idp.initiate_auth(ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
                                  AuthParameters={"REFRESH_TOKEN": result["RefreshToken"]})
    again = idp.get_user(AccessToken=refreshed["AuthenticationResult"]["AccessToken"])
    assert again["Username"] == username, (
        f"the refreshed access token belongs to {again['Username']!r}, expected {username!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
