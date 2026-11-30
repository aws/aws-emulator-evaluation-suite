"""user-auth-select-challenge-password-answer-issues-tokens."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-select-challenge-password-answer-issues-tokens"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_SECRET = "Choice-Based-L0gin!"


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    """Decoded payload of a compact JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """USER_AUTH with only a username offers SELECT_CHALLENGE listing PASSWORD; answering PASSWORD
    with a wrong password is refused without tokens, and with the user's password issues tokens
    that authenticate that user and whose refresh token signs in again.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-choice-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="choice-signin",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "chooser"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET,
                                Permanent=True)

    def select() -> dict:
        out = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                                AuthParameters={"USERNAME": user})
        assert out.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH without a preference answered challenge {out.get('ChallengeName')!r}"
        )
        assert "AuthenticationResult" not in out, "tokens were issued before any credential"
        offered = out["AvailableChallenges"]
        assert "PASSWORD" in offered, f"SELECT_CHALLENGE offered {offered!r}, no PASSWORD"
        return out

    def answer(session: str, password: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="SELECT_CHALLENGE",
            Session=session,
            ChallengeResponses={"USERNAME": user, "ANSWER": "PASSWORD", "PASSWORD": password},
        )

    refused = select()
    try:
        out = answer(refused["Session"], _SECRET + "x")
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a wrong PASSWORD answer was accepted, returning keys {sorted(out)!r}")
    assert err == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a wrong PASSWORD answer to SELECT_CHALLENGE answered {err!r}"
    )

    done = answer(select()["Session"], _SECRET)
    assert "ChallengeName" not in done, (
        f"a PASSWORD answer led to a further challenge {done.get('ChallengeName')!r}"
    )
    result = done["AuthenticationResult"]
    assert result["TokenType"] == "Bearer", f"token type was {result['TokenType']!r}"

    access = _claims(result["AccessToken"])
    assert access["client_id"] == client_id, "the access token names another app client"
    assert access["token_use"] == "access", f"token_use was {access['token_use']!r}"
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == user, f"the issued token belongs to {me['Username']!r}"

    renewed = idp.initiate_auth(ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
                                AuthParameters={"REFRESH_TOKEN": result["RefreshToken"]})
    again = renewed["AuthenticationResult"]
    assert _claims(again["AccessToken"])["client_id"] == client_id, (
        "the refreshed access token names another app client"
    )
    who = idp.get_user(AccessToken=again["AccessToken"])["Username"]
    assert who == user, f"the refreshed access token belongs to {who!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
