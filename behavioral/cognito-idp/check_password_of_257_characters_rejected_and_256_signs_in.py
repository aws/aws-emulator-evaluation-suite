"""password-of-257-characters-rejected-and-256-signs-in."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-of-257-characters-rejected-and-256-signs-in"
GROUP = "limits"
SERVICES = ["cognito-idp"]


def _long_password(length: int, filler: str) -> str:
    head = "Qz9#"
    return head + filler * (length - len(head))


def _err(call):
    """``(code, message)`` from the ClientError ``call`` raises; success fails the check."""
    try:
        res = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused but returned {sorted(res)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A password is at most 256 characters: AdminSetUserPassword and ChangePassword each set one
    of 256 that signs in, and each refuses 257 while the earlier password keeps signing in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    marker = ctx.unique_name("sim2real-pwlen")
    pool_id = idp.create_user_pool(PoolName=f"{marker}-pool", UserPoolTags={"sim2real": CHECK})[
        "UserPool"
    ]["Id"]

    def teardown_pool() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(teardown_pool)
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"{marker}-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = f"{marker}-member"
    first = "Start-Pw-7k" + marker[-5:]
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=first, Permanent=True)

    def sign_in(password: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )

    sign_in(first)
    too_long = _long_password(257, "m")
    wrong = ("NotAuthorizedException", "Incorrect username or password.")

    got = _err(
        lambda: idp.admin_set_user_password(
            UserPoolId=pool_id, Username=user, Password=too_long, Permanent=True
        )
    )
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'password' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), f"AdminSetUserPassword with 257 characters answered {got!r}"
    assert "AccessToken" in sign_in(first)["AuthenticationResult"], (
        "the original password stopped signing in after a refused AdminSetUserPassword"
    )

    at_limit = _long_password(256, "m")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=at_limit, Permanent=True)
    session = sign_in(at_limit)["AuthenticationResult"]
    who = idp.get_user(AccessToken=session["AccessToken"])["Username"]
    assert who == user, f"the 256-character password signed in as {who!r}"
    got = _err(lambda: sign_in(first))
    assert got == wrong, f"the password replaced by AdminSetUserPassword answered {got!r}"

    # ChangePassword accepts a 256-character proposal from the same token and previous password.
    changed = _long_password(256, "n")
    idp.change_password(
        AccessToken=session["AccessToken"], PreviousPassword=at_limit, ProposedPassword=changed
    )
    access = sign_in(changed)["AuthenticationResult"]["AccessToken"]
    got = _err(lambda: sign_in(at_limit))
    assert got == wrong, f"the password replaced by ChangePassword answered {got!r}"

    got = _err(
        lambda: idp.change_password(
            AccessToken=access, PreviousPassword=changed, ProposedPassword=too_long
        )
    )
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'proposedPassword' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), f"ChangePassword to 257 characters answered {got!r}"
    assert "AccessToken" in sign_in(changed)["AuthenticationResult"], (
        "the 256-character password stopped signing in after a refused ChangePassword"
    )

    # The last character counts: the 255-character prefix is a different, wrong password.
    got = _err(lambda: sign_in(changed[:-1]))
    assert got == wrong, f"signing in with the first 255 characters of the password answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
