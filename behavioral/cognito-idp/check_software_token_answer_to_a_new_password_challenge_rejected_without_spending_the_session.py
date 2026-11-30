"""software-token-answer-to-a-new-password-challenge-rejected-without-spending-the-session."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "software-token-answer-to-a-new-password-challenge-rejected-without-spending-the-session"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

ONE_TIME = "Handed-Out-6Pz!rc"
REPLACEMENT = "Picked-Later-3Nf$wy"
APP_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _code_and_message(call):
    """The refusal ``call`` raises as ``(code, message)``; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused, it returned {out!r}")


def _cleanup(delete, *missing):
    def call():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A SOFTWARE_TOKEN_MFA answer to a NEW_PASSWORD_REQUIRED session of a user with no authenticator is
    refused with CodeMismatchException, and the same session still accepts the new-password answer.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-stmnpr-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-stmnpr-app-"), ExplicitAuthFlows=APP_FLOWS
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_cleanup(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app), "ResourceNotFoundException"
    ))

    person = ctx.unique_name("newcomer-")
    idp.admin_create_user(UserPoolId=pool_id, Username=person, TemporaryPassword=ONE_TIME, MessageAction="SUPPRESS")
    ctx.on_cleanup(_cleanup(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=person),
        "UserNotFoundException", "ResourceNotFoundException",
    ))

    first = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH", AuthParameters={"USERNAME": person, "PASSWORD": ONE_TIME}
    )
    assert first.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a temporary password should open NEW_PASSWORD_REQUIRED, got {first.get('ChallengeName')!r}"
    )
    session = first["Session"]

    refused = _code_and_message(lambda: idp.respond_to_auth_challenge(
        ClientId=app,
        ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=session,
        ChallengeResponses={"USERNAME": person, "SOFTWARE_TOKEN_MFA_CODE": "482913"},
    ))
    expected = ("CodeMismatchException", "Invalid code or auth state for the user.")
    assert refused == expected, f"SOFTWARE_TOKEN_MFA on a new-password session answered {refused!r}, expected {expected!r}"

    before = idp.admin_get_user(UserPoolId=pool_id, Username=person)
    assert before["UserStatus"] == "FORCE_CHANGE_PASSWORD", f"the refused answer moved the user to {before['UserStatus']!r}"
    assert not before.get("UserMFASettingList"), (
        f"the refused answer left MFA settings on the user: {before.get('UserMFASettingList')!r}"
    )

    finished = idp.respond_to_auth_challenge(
        ClientId=app,
        ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=session,
        ChallengeResponses={"USERNAME": person, "NEW_PASSWORD": REPLACEMENT},
    )
    assert "ChallengeName" not in finished, f"the new-password answer returned {finished.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=finished["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == person, f"the access token from the same session resolves to {me['Username']!r}"

    relog = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH", AuthParameters={"USERNAME": person, "PASSWORD": REPLACEMENT}
    )
    assert "ChallengeName" not in relog, f"signing in with the chosen password returned {relog.get('ChallengeName')!r}"
    after = idp.admin_get_user(UserPoolId=pool_id, Username=person)["UserStatus"]
    assert after == "CONFIRMED", f"the user ended {after!r}, expected 'CONFIRMED'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
