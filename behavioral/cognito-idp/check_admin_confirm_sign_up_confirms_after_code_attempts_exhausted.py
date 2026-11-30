"""admin-confirm-sign-up-confirms-after-code-attempts-exhausted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-confirm-sign-up-confirms-after-code-attempts-exhausted"
GROUP = "sign-up"
SERVICES = ["cognito-idp"]

_SECRET = "Kv4#nWq8!zRt2m"
_WRONG_CODE = "000000"
_MAX_GUESSES = 20


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *absent: str):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _run


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once ConfirmSignUp has used up its wrong-code attempts, an administrator can still confirm
    the user with AdminConfirmSignUp, and the user can then sign in with the password.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminConfirmSignUp.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-exhaust-pool-"),
        UserPoolTags={"sim2real": "admin-confirm-after-exhaustion"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="exhaust-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = ctx.unique_name("pending-member-")
    signed = idp.sign_up(ClientId=app_id, Username=member, Password=_SECRET)
    assert signed["UserConfirmed"] is False, f"SignUp reported UserConfirmed={signed['UserConfirmed']!r}"

    def _confirm_wrong():
        return idp.confirm_sign_up(ClientId=app_id, Username=member, ConfirmationCode=_WRONG_CODE)

    # No code was ever delivered (nothing auto-verifies), so each guess is answered as stale
    # until the attempt allowance runs out; only the lockout, not where it falls, is graded.
    stale = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
    locked = (
        "CodeMismatchException",
        "Exceed max confirmation code attempts. Please resend confirmation code and retry.",
    )
    got = stale
    for attempt in range(1, _MAX_GUESSES + 1):
        got = _refusal(_confirm_wrong)
        if got == locked:
            break
        assert got == stale, f"wrong-code attempt {attempt} answered {got!r}"
    assert got == locked, f"{_MAX_GUESSES} wrong codes never reached the attempt lockout; the last answered {got!r}"

    status = idp.admin_get_user(UserPoolId=pool_id, Username=member)["UserStatus"]
    assert status == "UNCONFIRMED", f"user status after exhausted attempts was {status!r}, expected UNCONFIRMED"

    auth = {"USERNAME": member, "PASSWORD": _SECRET}
    got = _refusal(lambda: idp.initiate_auth(ClientId=app_id, AuthFlow="USER_PASSWORD_AUTH", AuthParameters=auth))
    assert got == ("UserNotConfirmedException", "User is not confirmed."), (
        f"sign-in before confirmation answered {got!r}"
    )

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=member)

    status = idp.admin_get_user(UserPoolId=pool_id, Username=member)["UserStatus"]
    assert status == "CONFIRMED", f"user status after AdminConfirmSignUp was {status!r}, expected CONFIRMED"

    tokens = idp.initiate_auth(ClientId=app_id, AuthFlow="USER_PASSWORD_AUTH", AuthParameters=auth)[
        "AuthenticationResult"
    ]
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == member, f"the issued access token belongs to {me['Username']!r}, not the confirmed user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
