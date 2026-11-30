"""respond-to-auth-challenge-new-password-from-history-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "respond-to-auth-challenge-new-password-from-history-rejected"
GROUP = "password-policy"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(call, *codes):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _new_password_session(idp, client_id, username, temporary):
    out = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": temporary},
    )
    assert out.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"signing in with the temporary password answered {out.get('ChallengeName')!r}"
    )
    return out["Session"]


def _answer(idp, client_id, username, session, new_password):
    return idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=session,
        ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": new_password},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With PasswordHistorySize set, answering NEW_PASSWORD_REQUIRED with a password the user held
    before is refused with PasswordHistoryPolicyViolationException and leaves the user unchanged,
    while a password outside the history completes the challenge and signs the user in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-users-passwords.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pw-history-"),
        UserPoolTier="ESSENTIALS",
        Policies={"PasswordPolicy": {"MinimumLength": 10, "PasswordHistorySize": 3}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    policy = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Policies"]["PasswordPolicy"]
    assert policy.get("PasswordHistorySize") == 3, f"the pool kept password policy {policy!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-pw-history-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = "history-holder"
    earlier, temporary, unused = "Granite-Meadow-72", "Willow-Signal-19", "Copper-Orchard-36"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=earlier, Permanent=True)
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=temporary, Permanent=False)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", f"a temporary password left the user {status!r}"

    session = _new_password_session(idp, client_id, username, temporary)
    got = _refusal(lambda: _answer(idp, client_id, username, session, earlier))
    assert got == ("PasswordHistoryPolicyViolationException", "Password has previously been used"), (
        f"answering NEW_PASSWORD_REQUIRED with an earlier password gave {got!r}"
    )

    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", f"the refused answer moved the user to {status!r}"
    got = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": earlier},
    ))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the refused earlier password gave {got!r}"
    )

    session = _new_password_session(idp, client_id, username, temporary)
    done = _answer(idp, client_id, username, session, unused)
    assert "AccessToken" in done.get("AuthenticationResult", {}), (
        f"a password outside the history did not complete the challenge: {sorted(done)!r}"
    )
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert who["Username"] == username, f"the issued token belongs to {who['Username']!r}"
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", f"after a fresh new password the user is {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
