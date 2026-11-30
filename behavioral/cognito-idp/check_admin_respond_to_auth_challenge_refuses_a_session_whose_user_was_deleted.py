"""admin-respond-to-auth-challenge-refuses-a-session-whose-user-was-deleted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-auth-challenge-refuses-a-session-whose-user-was-deleted"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_FIRST_PASSWORD = "Start-Pw-41aZ!"
_CHOSEN_PASSWORD = "Chosen-Pw-82bY!"
_DEAD_SESSION = ("NotAuthorizedException", "Invalid session for the user.")


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success raises, naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(answer)!r}")


def _gone(code: str):
    """A cleanup step that treats ``code`` as already deleted and raises on any other error."""

    def wrap(undo):
        def run_undo() -> None:
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != code:
                    raise

        return run_undo

    return wrap


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD_REQUIRED session is refused once its user is deleted, while a twin user's
    identical answer signs in; the session follows the username, so it signs in again once the
    name is re-created, and the chosen password then works."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-midauth-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": "midauth-delete"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone("ResourceNotFoundException")(lambda: idp.delete_user_pool(UserPoolId=pool_id)))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="midauth-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    kept, doomed = ctx.unique_name("kept-"), ctx.unique_name("doomed-")
    for name in (kept, doomed):
        idp.admin_create_user(
            UserPoolId=pool_id, Username=name, TemporaryPassword=_FIRST_PASSWORD, MessageAction="SUPPRESS"
        )
        ctx.on_cleanup(
            _gone("UserNotFoundException")(
                lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n)
            )
        )

    def start(name: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": _FIRST_PASSWORD},
        )

    def answer(name: str, session: str) -> dict:
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id,
            ClientId=client_id,
            ChallengeName="NEW_PASSWORD_REQUIRED",
            Session=session,
            ChallengeResponses={"USERNAME": name, "NEW_PASSWORD": _CHOSEN_PASSWORD},
        )

    kept_start, doomed_start = start(kept), start(doomed)
    for who, started in (("kept", kept_start), ("doomed", doomed_start)):
        assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
            f"{who} user's first sign-in should be challenged NEW_PASSWORD_REQUIRED, got "
            f"{started.get('ChallengeName')!r}"
        )

    idp.admin_delete_user(UserPoolId=pool_id, Username=doomed)

    got = _refusal(lambda: answer(doomed, doomed_start["Session"]))
    assert got == _DEAD_SESSION, f"answering for a deleted user should give {_DEAD_SESSION!r}, got {got!r}"

    kept_done = answer(kept, kept_start["Session"])
    assert kept_done.get("AuthenticationResult", {}).get("AccessToken"), (
        f"the twin user's identical answer should sign in; it returned keys {sorted(kept_done)!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=kept)["UserStatus"]
    assert status == "CONFIRMED", f"the twin user should be CONFIRMED after its answer, got {status!r}"

    missing = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=doomed))
    assert missing == ("UserNotFoundException", "User does not exist."), (
        f"the deleted user should read as missing, got {missing!r}"
    )

    idp.admin_create_user(
        UserPoolId=pool_id, Username=doomed, TemporaryPassword=_FIRST_PASSWORD, MessageAction="SUPPRESS"
    )
    revived = answer(doomed, doomed_start["Session"])
    assert revived.get("AuthenticationResult", {}).get("AccessToken"), (
        "once the name exists again, the identical answer on the earlier session should sign in; "
        f"it returned keys {sorted(revived)!r}"
    )
    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": doomed, "PASSWORD": _CHOSEN_PASSWORD},
    )
    assert "ChallengeName" not in signed_in and signed_in["AuthenticationResult"].get("AccessToken"), (
        "the re-created user should now sign in with the chosen password and no challenge, got "
        f"challenge {signed_in.get('ChallengeName')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
