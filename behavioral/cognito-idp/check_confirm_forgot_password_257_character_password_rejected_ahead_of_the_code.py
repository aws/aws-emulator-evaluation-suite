"""confirm-forgot-password-257-character-password-rejected-ahead-of-the-code."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-forgot-password-257-character-password-rejected-ahead-of-the-code"
GROUP = "limits"
SERVICES = ["cognito-idp"]

LIMIT = 256
FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
CURRENT = "Current-Pass-9!"
UNISSUED_CODE = "246802"
NO_CODE = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
WRONG = ("NotAuthorizedException", "Incorrect username or password.")
TOO_LONG = (
    "InvalidParameterException",
    "1 validation error detected: Value at 'password' failed to satisfy constraint: "
    f"Member must have length less than or equal to {LIMIT}",
)


def _secret(length: int) -> str:
    """A password of ``length`` characters with upper, lower, digit and symbol characters."""
    return "Wd3@" + "".join("tY6^hJ9("[i % 8] for i in range(length - 4))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ConfirmForgotPassword refuses a 257-character password with InvalidParameterException before it
    looks at the code, while 256 characters pass validation to the code check (ExpiredCodeException
    with none issued; this grades the order, not acceptance); neither attempt changes the password.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cfp-len-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool returned an Id of {len(pool_id)} chars, not <region>_<alphanumerics>"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-cfp-app-"), ExplicitAuthFlows=FLOWS,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId of {len(client_id)} chars off [\\w+]+"
    )

    user = ctx.unique_name("sim2real-u-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda p=pool_id, u=user: idp.admin_delete_user(UserPoolId=p, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=CURRENT, Permanent=True)

    def confirm(password):
        return lambda: idp.confirm_forgot_password(
            ClientId=client_id, Username=user, ConfirmationCode=UNISSUED_CODE, Password=password)

    at_limit = _secret(LIMIT)
    over_limit = _secret(LIMIT + 1)
    assert (len(at_limit), len(over_limit)) == (LIMIT, LIMIT + 1), "password lengths were built wrong"

    control = _refusal(confirm(at_limit))
    assert control == NO_CODE, f"a 256-character password with no code issued gave {control!r}, expected {NO_CODE!r}"

    got = _refusal(confirm(over_limit))
    assert got == TOO_LONG, f"a 257-character password gave {got!r}, expected {TOO_LONG!r}"

    tokens = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": CURRENT},
    )["AuthenticationResult"]
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == user, "the unchanged password signed in as a different user"

    for attempted in (at_limit, over_limit):
        stale = _refusal(lambda pw=attempted: idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": pw},
        ))
        assert stale == WRONG, (
            f"signing in with the {len(attempted)}-character password ConfirmForgotPassword refused "
            f"gave {stale!r}, expected {WRONG!r}"
        )

    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "CONFIRMED", f"the refused resets left the user {status!r}, expected CONFIRMED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
