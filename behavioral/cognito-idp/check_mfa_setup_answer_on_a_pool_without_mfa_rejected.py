"""mfa-setup-answer-on-a-pool-without-mfa-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-setup-answer-on-a-pool-without-mfa-rejected"
GROUP = "auth-challenges"
SERVICES = ["cognito-idp"]

_HANDED_OUT = "Handed-Out-7788"
_REPLACEMENT = "Replacement-5566"
_MISMATCH = ("NotAuthorizedException", "Invalid session for the user.")
_SPENT = ("NotAuthorizedException", "Invalid session for the user, session can only be used once.")


def _gone_ok(undo, *absent: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return
            raise

    return call


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(outcome)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a pool with MFA off, answering a NEW_PASSWORD_REQUIRED session as MFA_SETUP is refused, spends
    that Session and leaves the user FORCE_CHANGE_PASSWORD with no MFA; a fresh sign-in completes.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-nomfa-"),
        UserPoolTags={"sim2real": CHECK},
        MfaConfiguration="OFF",
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-nomfa-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = ctx.unique_name("operator-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, TemporaryPassword=_HANDED_OUT, MessageAction="SUPPRESS"
    )
    ctx.on_cleanup(_gone_ok(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))

    assert idp.get_user_pool_mfa_config(UserPoolId=pool_id)["MfaConfiguration"] == "OFF", "the pool's MFA is not OFF"
    started = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _HANDED_OUT},
    )
    assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"the temporary password led to {started.get('ChallengeName')!r}"
    )
    session = started["Session"]

    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="MFA_SETUP", Session=session,
        ChallengeResponses={"USERNAME": username},
    ))
    assert got == _MISMATCH, f"an MFA_SETUP answer gave {got!r}, expected {_MISMATCH!r}"

    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    assert user["UserStatus"] == "FORCE_CHANGE_PASSWORD", f"the refused answer moved the user to {user['UserStatus']!r}"
    assert not user.get("UserMFASettingList"), f"the refused answer left MFA settings {user.get('UserMFASettingList')!r}"

    def complete(token: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=token,
            ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": _REPLACEMENT},
        )

    replay = _refusal(lambda: complete(session))
    assert replay == _SPENT, f"the issued challenge on the refused Session gave {replay!r}, expected {_SPENT!r}"
    assert idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"] == "FORCE_CHANGE_PASSWORD", (
        "the spent Session still changed the user's password"
    )

    fresh = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _HANDED_OUT},
    )
    assert fresh.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a second sign-in with the temporary password led to {fresh.get('ChallengeName')!r}"
    )
    finished = complete(fresh["Session"])
    assert "ChallengeName" not in finished, f"the issued challenge's answer led to {finished.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=finished["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == username, f"the access token resolves to {me['Username']!r}"
    assert idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"] == "CONFIRMED", (
        "the completed challenge did not confirm the user"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
