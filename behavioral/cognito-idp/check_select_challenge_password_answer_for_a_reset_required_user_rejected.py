"""select-challenge-password-answer-for-a-reset-required-user-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-challenge-password-answer-for-a-reset-required-user-rejected"
GROUP = "user-state"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"
_PASSWORD = "Hn6#vRq3-Ty8p"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _select_challenge(idp, client_id: str, user: str) -> str:
    """Start choice-based sign-in and return the SELECT_CHALLENGE session, asserting PASSWORD is offered."""
    start = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": user})
    assert start.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"USER_AUTH answered challenge {start.get('ChallengeName')!r}, expected SELECT_CHALLENGE"
    )
    offered = set(start.get("AvailableChallenges", []))
    assert "PASSWORD" in offered, f"SELECT_CHALLENGE offered {sorted(offered)!r}, without PASSWORD"
    return start["Session"]


def _answer_password(idp, client_id: str, session: str, user: str):
    return idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="SELECT_CHALLENGE",
        Session=session,
        ChallengeResponses={"USERNAME": user, "ANSWER": "PASSWORD", "PASSWORD": _PASSWORD},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Answering SELECT_CHALLENGE with PASSWORD for a user reset after the challenge was issued is
    refused with PasswordResetRequiredException and signs nobody in; once reset is cleared it succeeds.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RespondToAuthChallenge.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-sel-reset-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="choice-app",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = "reader-b"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=user,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX}, {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)

    # The challenge is issued while the user is CONFIRMED; the reset lands before it is answered.
    session = _select_challenge(idp, client_id, user)
    idp.admin_reset_user_password(UserPoolId=pool_id, Username=user)

    got = _refusal(lambda: _answer_password(idp, client_id, session, user))
    assert got == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"answering PASSWORD for a RESET_REQUIRED user gave {got!r}"
    )
    # Effect absent: the refused answer left the reset in force.
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after the refused answer the user is {status!r}, not RESET_REQUIRED"

    # Restore, then the identical answer to a fresh challenge signs the user in.
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)
    fresh = _select_challenge(idp, client_id, user)
    result = _answer_password(idp, client_id, fresh, user).get("AuthenticationResult") or {}
    assert result.get("AccessToken"), f"the restored user's PASSWORD answer issued no tokens: {sorted(result)!r}"
    me = idp.get_user(AccessToken=result["AccessToken"])["Username"]
    assert me == user, f"the issued access token names {me!r}, expected {user!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
