"""device-srp-answer-to-a-new-password-challenge-refused-and-spends-the-session."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-srp-answer-to-a-new-password-challenge-refused-and-spends-the-session"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

FIRST_SECRET = "Issued-Temp-4Lk!vz"
CHOSEN_SECRET = "Chosen-Perm-9Tq@hd"
FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _refused(call):
    """``(code, message)`` of a refused call; a call that succeeds fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {reply!r}")


def _undo(delete, *absent):
    def go():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A DEVICE_SRP_AUTH answer to a NEW_PASSWORD_REQUIRED session is refused because the user has not
    authenticated; it leaves the user unchanged and spends the session, while a fresh session completes.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devsrp-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-devsrp-app-"), ExplicitAuthFlows=FLOWS
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app), "ResourceNotFoundException"
    ))

    login = ctx.unique_name("invitee-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=login, TemporaryPassword=FIRST_SECRET, MessageAction="SUPPRESS"
    )
    ctx.on_cleanup(_undo(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=login),
        "UserNotFoundException", "ResourceNotFoundException",
    ))

    def open_session() -> str:
        reply = idp.initiate_auth(
            ClientId=app,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": login, "PASSWORD": FIRST_SECRET},
        )
        assert reply.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
            f"a temporary password should open NEW_PASSWORD_REQUIRED, got {reply.get('ChallengeName')!r}"
        )
        return reply["Session"]

    def set_password(session: str):
        return idp.respond_to_auth_challenge(
            ClientId=app,
            ChallengeName="NEW_PASSWORD_REQUIRED",
            Session=session,
            ChallengeResponses={"USERNAME": login, "NEW_PASSWORD": CHOSEN_SECRET},
        )

    session = open_session()
    # a device key of the documented <region>_<uuid> form that no device sign-in ever issued
    unknown_device = f"{ctx.region}_7b3f0c2e-5d41-4a8e-9c6b-1f2a3e4d5c6b"
    got = _refused(lambda: idp.respond_to_auth_challenge(
        ClientId=app,
        ChallengeName="DEVICE_SRP_AUTH",
        Session=session,
        ChallengeResponses={"USERNAME": login, "DEVICE_KEY": unknown_device, "SRP_A": "a1b2c3d4"},
    ))
    want = ("NotAuthorizedException", "Cannot initiate DEVICE_SRP_AUTH flow without first authenticating")
    assert got == want, f"DEVICE_SRP_AUTH before authenticating answered {got!r}, expected {want!r}"

    status = idp.admin_get_user(UserPoolId=pool_id, Username=login)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", f"the refused answer moved the user to {status!r}"

    spent = _refused(lambda: set_password(session))
    used = ("NotAuthorizedException", "Invalid session for the user, session can only be used once.")
    assert spent == used, f"the session the refused answer consumed answered {spent!r}, expected {used!r}"

    done = set_password(open_session())
    assert "ChallengeName" not in done, f"the legal answer on a fresh session returned {done.get('ChallengeName')!r}"
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert who["Username"] == login, f"the issued access token resolves to {who['Username']!r}"
    status = idp.admin_get_user(UserPoolId=pool_id, Username=login)["UserStatus"]
    assert status == "CONFIRMED", f"after the new password was set the user is {status!r}, expected 'CONFIRMED'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
