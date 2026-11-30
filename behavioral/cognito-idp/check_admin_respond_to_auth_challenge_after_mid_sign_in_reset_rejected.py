"""admin-respond-to-auth-challenge-after-mid-sign-in-reset-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-auth-challenge-after-mid-sign-in-reset-rejected"
GROUP = "auth-challenges"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only when the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(answer)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A choice-based sign-in opened before an administrator resets the password cannot be
    finished: answering its SELECT_CHALLENGE with the password gives PasswordResetRequiredException,
    while a sibling user's identical answer issues tokens.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-choicereset-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="choice-signin",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    password = "Choice-Reset-Pass-3k"
    for username in ("richard.roe", "martha.rivera"):
        idp.admin_create_user(
            UserPoolId=pool_id,
            Username=username,
            MessageAction="SUPPRESS",
            UserAttributes=[
                {"Name": "email", "Value": _MAILBOX},
                {"Name": "email_verified", "Value": "true"},
            ],
        )
        ctx.on_cleanup(
            _teardown(
                lambda u=username: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
                "UserNotFoundException",
                "ResourceNotFoundException",
            )
        )
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=username, Password=password, Permanent=True
        )

    def begin(username: str) -> str:
        opened = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": username},
        )
        assert opened.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH with no preferred factor opened {opened.get('ChallengeName')!r}"
        )
        assert "PASSWORD" in opened["AvailableChallenges"], (
            f"the offered factors were {opened['AvailableChallenges']!r}, PASSWORD missing"
        )
        return opened["Session"]

    def answer(username: str, session: str):
        return lambda: idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id,
            ClientId=client_id,
            ChallengeName="SELECT_CHALLENGE",
            Session=session,
            ChallengeResponses={"USERNAME": username, "ANSWER": "PASSWORD", "PASSWORD": password},
        )

    reset_session = begin("richard.roe")
    sibling_session = begin("martha.rivera")

    idp.admin_reset_user_password(UserPoolId=pool_id, Username="richard.roe")
    status = idp.admin_get_user(UserPoolId=pool_id, Username="richard.roe")["UserStatus"]
    assert status == "RESET_REQUIRED", f"after the admin reset the user is {status!r}"

    refused = _refusal(answer("richard.roe", reset_session))
    expected = ("PasswordResetRequiredException", "Password reset required for the user")
    assert refused == expected, (
        f"finishing the sign-in of a RESET_REQUIRED user answered {refused!r}, expected {expected!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username="richard.roe")["UserStatus"]
    assert status == "RESET_REQUIRED", f"the refused answer moved the user to {status!r}"

    # control: the sibling's identical answer in the same pool completes with tokens
    done = answer("martha.rivera", sibling_session)()
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == "martha.rivera", f"the sibling's tokens resolved to {who!r}"

    # restore: a permanent password lets a new choice-based sign-in finish for the same user
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username="richard.roe", Password=password, Permanent=True
    )
    restored = answer("richard.roe", begin("richard.roe"))()
    who = idp.get_user(AccessToken=restored["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == "richard.roe", f"after the restore the tokens resolved to {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
