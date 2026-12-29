"""respond-to-auth-challenge-answered-with-the-spent-initiate-session-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-to-auth-challenge-answered-with-the-spent-initiate-session-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]


def _error_of(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _delete_pool(idp, pool_id: str) -> None:
    """Delete the pool, treating an already-absent pool as done."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _session_of(answer: dict, step: str) -> str:
    """The Session ``answer`` carries, held to the model's 20 to 4096 character bound."""
    session = answer.get("Session")
    assert isinstance(session, str) and 20 <= len(session) <= 4096, (
        f"the {step} session is not a 20-4096 character token: {len(session or '')} characters")
    return session


def _status(idp, pool_id: str, user: str) -> str:
    return idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each RespondToAuthChallenge step takes the Session the previous step returned: answering
    NEW_PASSWORD_REQUIRED with the spent InitiateAuth session is a NotAuthorizedException, the next one works.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RespondToAuthChallenge.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-chain-pool"),
                                   UserPoolTags={"sim2real": CHECK})["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _delete_pool(idp, p))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned a pool id of {len(pool_id)} characters outside <region>_<alnum>")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="chain-app",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a client id of {len(client_id)} characters off its pattern")

    user = ctx.unique_name("chain-user").lower()
    temporary, chosen = "Tmp-chain!4Rv9qXm", "Kept-chain!7Lp2wDs"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, TemporaryPassword=temporary, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": f"success+{user}@simulator.amazonses.com"}])
    assert _status(idp, pool_id, user) == "FORCE_CHANGE_PASSWORD", "a new user is not FORCE_CHANGE_PASSWORD"

    opened = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                               AuthParameters={"USERNAME": user})
    assert opened.get("ChallengeName") == "SELECT_CHALLENGE", f"USER_AUTH answered {opened!r}"
    first_session = _session_of(opened, "InitiateAuth")

    picked = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_CHALLENGE", Session=first_session,
        ChallengeResponses={"USERNAME": user, "ANSWER": "PASSWORD", "PASSWORD": temporary})
    assert picked.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", f"the password answer gave {picked!r}"
    assert "AuthenticationResult" not in picked, "tokens were issued before the new password was set"
    next_session = _session_of(picked, "SELECT_CHALLENGE")
    assert next_session != first_session, "the challenge step returned the session it was given"

    stale = _error_of(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=first_session,
        ChallengeResponses={"USERNAME": user, "NEW_PASSWORD": chosen}))
    assert stale == ("NotAuthorizedException", "Invalid session provided for the user."), (
        f"the spent InitiateAuth session answered {stale!r}")
    after_stale = _status(idp, pool_id, user)
    assert after_stale == "FORCE_CHANGE_PASSWORD", f"the refused answer moved the user to {after_stale!r}"

    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=next_session,
        ChallengeResponses={"USERNAME": user, "NEW_PASSWORD": chosen})
    assert "ChallengeName" not in done, f"the chained session answered challenge {done!r}"
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == user, f"the chained session signed in as {who!r}, expected {user!r}"
    final = _status(idp, pool_id, user)
    assert final == "CONFIRMED", f"after the chained answer the user reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
