"""sign-up-password-of-257-characters-rejected-and-256-signs-in."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-password-of-257-characters-rejected-and-256-signs-in"
GROUP = "limits"
SERVICES = ["cognito-idp"]

LIMIT = 256
FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
WRONG = ("NotAuthorizedException", "Incorrect username or password.")
TOO_LONG = (
    "InvalidParameterException",
    "1 validation error detected: Value at 'password' failed to satisfy constraint: "
    f"Member must have length less than or equal to {LIMIT}",
)


def _secret(length: int) -> str:
    """A password of ``length`` characters that holds every class the default policy asks for."""
    head = "Kq4%"
    body = "".join("mN8&pR2*"[i % 8] for i in range(length - len(head)))
    return head + body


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
    """SignUp takes a password of exactly 256 characters, which then signs in whole (its 255-character
    prefix is refused), and refuses 257 with InvalidParameterException, creating no user.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-signup-len-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool returned an Id of {len(pool_id)} chars, not <region>_<alphanumerics>"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-signup-app-"), ExplicitAuthFlows=FLOWS,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId of {len(client_id)} chars off [\\w+]+"
    )

    at_limit = _secret(LIMIT)
    over_limit = _secret(LIMIT + 1)
    assert len(at_limit) == LIMIT and len(over_limit) == LIMIT + 1, "password lengths were built wrong"

    first = ctx.unique_name("sim2real-u-")
    ctx.on_cleanup(_teardown(lambda p=pool_id, u=first: idp.admin_delete_user(UserPoolId=p, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
    signed = idp.sign_up(ClientId=client_id, Username=first, Password=at_limit)
    assert signed["UserConfirmed"] is False, f"a fresh sign-up reported UserConfirmed={signed['UserConfirmed']!r}"
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=first)

    tokens = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": first, "PASSWORD": at_limit},
    )["AuthenticationResult"]
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == first, f"the 256-character password signed in as a user of {len(me['Username'])} chars"

    prefix = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": first, "PASSWORD": at_limit[:-1]},
    ))
    assert prefix == WRONG, f"the stored password's 255-character prefix gave {prefix!r}, expected {WRONG!r}"

    second = ctx.unique_name("sim2real-u-")
    ctx.on_cleanup(_teardown(lambda p=pool_id, u=second: idp.admin_delete_user(UserPoolId=p, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
    got = _refusal(lambda: idp.sign_up(ClientId=client_id, Username=second, Password=over_limit))
    assert got == TOO_LONG, f"a 257-character sign-up password gave {got!r}, expected {TOO_LONG!r}"

    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=second))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"the refused sign-up left a user behind: AdminGetUser gave {absent!r}"
    )

    retry = idp.sign_up(ClientId=client_id, Username=second, Password=at_limit)
    assert retry["UserConfirmed"] is False, f"the same name at 256 characters gave {retry['UserConfirmed']!r}"
    status = idp.admin_get_user(UserPoolId=pool_id, Username=second)["UserStatus"]
    assert status == "UNCONFIRMED", f"the 256-character sign-up left the user {status!r}, expected UNCONFIRMED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
