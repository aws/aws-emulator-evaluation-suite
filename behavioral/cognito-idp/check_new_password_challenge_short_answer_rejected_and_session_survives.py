"""new-password-challenge-short-answer-rejected-and-session-survives."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-challenge-short-answer-rejected-and-session-survives"
GROUP = "auth-challenges"
SERVICES = ["cognito-idp"]

_MIN_LENGTH = 10
_ISSUED = "Issued-Code-0001"
_ONE_SHORT = "q" * (_MIN_LENGTH - 1)
_AT_MINIMUM = "w" * _MIN_LENGTH
_TOO_SHORT = ("InvalidPasswordException", "Password does not conform to policy: Password not long enough")
_INCORRECT = ("NotAuthorizedException", "Incorrect username or password.")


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


def _status(idp, pool_id: str, username: str) -> str:
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RespondToAuthChallenge refuses a NEW_PASSWORD_REQUIRED answer one character under the policy
    minimum with InvalidPasswordException, leaving the user FORCE_CHANGE_PASSWORD; the same Session
    then accepts a password at the minimum, which signs in while the refused one does not.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-npr-len-"),
        UserPoolTags={"sim2real": CHECK},
        Policies={"PasswordPolicy": {"MinimumLength": _MIN_LENGTH, "RequireUppercase": False,
                                     "RequireLowercase": False, "RequireNumbers": False,
                                     "RequireSymbols": False}},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-npr-len-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = ctx.unique_name("learner-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, TemporaryPassword=_ISSUED, MessageAction="SUPPRESS"
    )
    ctx.on_cleanup(_gone_ok(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))

    started = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _ISSUED},
    )
    assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"the temporary password led to {started.get('ChallengeName')!r}"
    )
    session = started["Session"]

    def answer(new_password: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=session,
            ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": new_password},
        )

    got = _refusal(lambda: answer(_ONE_SHORT))
    assert got == _TOO_SHORT, f"a {len(_ONE_SHORT)}-character answer gave {got!r}, expected {_TOO_SHORT!r}"
    assert _status(idp, pool_id, username) == "FORCE_CHANGE_PASSWORD", (
        f"the refused answer moved the user to {_status(idp, pool_id, username)!r}"
    )

    finished = answer(_AT_MINIMUM)
    assert "ChallengeName" not in finished, f"the legal answer led to {finished.get('ChallengeName')!r}"
    result = finished["AuthenticationResult"]
    assert result["TokenType"] == "Bearer", f"TokenType is {result.get('TokenType')!r}"
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == username, f"the issued access token resolves to {me['Username']!r}"
    assert _status(idp, pool_id, username) == "CONFIRMED", (
        f"after the legal answer the user is {_status(idp, pool_id, username)!r}"
    )

    signed_in = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _AT_MINIMUM},
    )
    assert "AuthenticationResult" in signed_in, f"the accepted password met {signed_in.get('ChallengeName')!r}"
    refused = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _ONE_SHORT},
    ))
    assert refused == _INCORRECT, f"the refused password at sign-in gave {refused!r}, expected {_INCORRECT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
