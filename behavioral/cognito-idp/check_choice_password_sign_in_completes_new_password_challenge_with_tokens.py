"""choice-password-sign-in-completes-new-password-challenge-with-tokens."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "choice-password-sign-in-completes-new-password-challenge-with-tokens"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]


def _undo(action, *gone: str):
    """Cleanup that runs ``action`` and raises unless the error says the resource is already gone."""

    def _run() -> None:
        try:
            action()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return _run


def _refusal(call) -> tuple:
    """``(code, message)`` of a refused call; an accepted call fails the check with its answer."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """USER_AUTH's PASSWORD challenge with an admin-set temporary password yields NEW_PASSWORD_REQUIRED;
    answering it issues tokens, confirms the user and retires the temporary password.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-npr-choice-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))

    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-npr-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _undo(
            lambda p=pool, c=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
            "ResourceNotFoundException",
        )
    )

    newcomer = ctx.unique_name("sim2real-npr-user-")
    temporary = f"Tmp7!{uuid.uuid4().hex[:16]}"
    chosen = f"New8@{uuid.uuid4().hex}"
    idp.admin_create_user(
        UserPoolId=pool, Username=newcomer, TemporaryPassword=temporary, MessageAction="SUPPRESS"
    )
    ctx.on_cleanup(
        _undo(
            lambda p=pool, u=newcomer: idp.admin_delete_user(UserPoolId=p, Username=u),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    before = idp.admin_get_user(UserPoolId=pool, Username=newcomer)["UserStatus"]
    assert before == "FORCE_CHANGE_PASSWORD", f"a user with a temporary password reads status {before!r}"

    def sign_in(password: str) -> dict:
        return idp.initiate_auth(
            ClientId=app,
            AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": newcomer, "PREFERRED_CHALLENGE": "PASSWORD", "PASSWORD": password},
        )

    first = sign_in(temporary)
    assert first.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"the temporary password answered challenge {first.get('ChallengeName')!r}, keys {sorted(first)!r}"
    )
    assert "AuthenticationResult" not in first, "tokens were issued before the new password was set"

    done = idp.respond_to_auth_challenge(
        ClientId=app,
        ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=first["Session"],
        ChallengeResponses={"USERNAME": newcomer, "NEW_PASSWORD": chosen},
    )
    assert "ChallengeName" not in done, f"the new password answered challenge {done.get('ChallengeName')!r}"
    issued = done["AuthenticationResult"]
    assert {"AccessToken", "IdToken", "RefreshToken"} <= set(issued), f"tokens issued: {sorted(issued)!r}"
    who = idp.get_user(AccessToken=issued["AccessToken"])["Username"]
    assert who == newcomer, f"the issued access token resolved to {who!r}, expected the new user"

    status = None
    for _ in range(10):
        status = idp.admin_get_user(UserPoolId=pool, Username=newcomer)["UserStatus"]
        if status == "CONFIRMED":
            break
        time.sleep(1.0)
    assert status == "CONFIRMED", f"after the new password the user reads status {status!r}"

    got = _refusal(lambda: sign_in(temporary))
    expected = ("NotAuthorizedException", "Incorrect username or password.")
    assert got == expected, f"the retired temporary password answered {got!r}, expected {expected!r}"

    later = sign_in(chosen)
    assert "ChallengeName" not in later, f"the chosen password answered challenge {later.get('ChallengeName')!r}"
    again = idp.get_user(AccessToken=later["AuthenticationResult"]["AccessToken"])["Username"]
    assert again == newcomer, f"a sign-in with the chosen password resolved to {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
