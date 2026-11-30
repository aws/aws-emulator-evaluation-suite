"""admin-set-user-password-leading-space-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-set-user-password-leading-space-rejected"
GROUP = "password-policy"
SERVICES = ["cognito-idp"]

_PATTERN_REFUSAL = (
    "1 validation error detected: Value at 'password' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: ^[\\S]+.*[\\S]+$"
)


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A password that begins with a space is refused and never becomes the user's password,
    while the same characters without the leading space are accepted and sign the user in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-users-passwords.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwlead"),
        UserPoolTier="LITE",
        Policies={"PasswordPolicy": {
            "MinimumLength": 8,
            "RequireUppercase": False,
            "RequireLowercase": False,
            "RequireNumbers": False,
            "RequireSymbols": False,
        }},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-pwlead-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("sim2real-holder")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")

    bare = "riverstone"
    padded = " " + bare

    got = _refusal(lambda: idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=padded, Permanent=True))
    assert got == ("InvalidParameterException", _PATTERN_REFUSAL), (
        f"a password starting with a space was answered {got!r}"
    )

    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", (
        f"after the refused password the user status moved to {status!r}"
    )
    got = _refusal(lambda: idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": padded},
    ))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the refused password was answered {got!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=bare,
                                Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "CONFIRMED", f"after the accepted password the user status was {status!r}"
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": bare},
    )
    me = idp.get_user(AccessToken=auth["AuthenticationResult"]["AccessToken"])["Username"]
    assert me == user, f"the issued access token resolves to {me!r}, expected {user!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
