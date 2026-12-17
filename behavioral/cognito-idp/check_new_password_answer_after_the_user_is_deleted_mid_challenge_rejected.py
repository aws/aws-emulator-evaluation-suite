"""new-password-answer-after-the-user-is-deleted-mid-challenge-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-answer-after-the-user-is-deleted-mid-challenge-rejected"
GROUP = "auth-challenge"
SERVICES = ["cognito-idp"]

_ISSUED_PASSWORD = "Issued#Pass4word"
_CHOSEN_PASSWORD = "Chosen#Pass7word"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD_REQUIRED answer sent through RespondToAuthChallenge after the user is deleted
    is refused as an invalid session: no tokens are issued and the user is not brought back.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-npdel-"),
        Policies={"PasswordPolicy": {"MinimumLength": 10}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<alphanumerics>"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="npdel-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        PreventUserExistenceErrors="LEGACY",
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]+", client_id), f"app client id {client_id!r} is not lowercase alphanumerics"

    sessions = {}
    for name in ("kept-user", "doomed-user"):
        idp.admin_create_user(UserPoolId=pool_id, Username=name,
                              TemporaryPassword=_ISSUED_PASSWORD, MessageAction="SUPPRESS")
        ctx.on_cleanup(_teardown(lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n),
                                 "UserNotFoundException", "ResourceNotFoundException"))
        started = idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": _ISSUED_PASSWORD},
        )
        assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED" and started.get("Session"), (
            f"first sign-in of {name} should be challenged NEW_PASSWORD_REQUIRED with a session, got "
            f"{started.get('ChallengeName')!r}"
        )
        sessions[name] = started["Session"]

    # Positive control: the twin user's identical answer completes and the tokens it gets are live.
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=sessions["kept-user"],
        ChallengeResponses={"USERNAME": "kept-user", "NEW_PASSWORD": _CHOSEN_PASSWORD},
    )
    assert "ChallengeName" not in done, f"control answer led to another challenge {done.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == "kept-user", f"control access token resolves to {me['Username']!r}"

    idp.admin_delete_user(UserPoolId=pool_id, Username="doomed-user")

    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=sessions["doomed-user"],
        ChallengeResponses={"USERNAME": "doomed-user", "NEW_PASSWORD": _CHOSEN_PASSWORD},
    ))
    expected = ("NotAuthorizedException", "Invalid session for the user.")
    assert got == expected, f"answer for the deleted user's session gave {got!r}, expected {expected!r}"

    # The refused answer neither recreated the user nor stored the chosen password.
    gone = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username="doomed-user"))
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"reading the deleted user after the refused answer gave {gone!r}"
    )
    sign_in = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "doomed-user", "PASSWORD": _CHOSEN_PASSWORD},
    ))
    assert sign_in == ("UserNotFoundException", "User does not exist."), (
        f"signing in as the deleted user with the chosen password gave {sign_in!r}"
    )

    kept = idp.admin_get_user(UserPoolId=pool_id, Username="kept-user")
    assert kept["UserStatus"] == "CONFIRMED", f"control user status is {kept['UserStatus']!r}, expected CONFIRMED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
