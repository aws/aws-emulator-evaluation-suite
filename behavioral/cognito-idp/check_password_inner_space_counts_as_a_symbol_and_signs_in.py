"""password-inner-space-counts-as-a-symbol-and-signs-in."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-inner-space-counts-as-a-symbol-and-signs-in"
GROUP = "password-policy"
SERVICES = ["cognito-idp"]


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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A space between other characters satisfies a symbols-only password policy: the policy
    refuses the same letters without it, and the spaced password then signs the user in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-users-passwords.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwspace"),
        UserPoolTier="LITE",
        Policies={"PasswordPolicy": {
            "MinimumLength": 8,
            "RequireUppercase": False,
            "RequireLowercase": False,
            "RequireNumbers": False,
            "RequireSymbols": True,
        }},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-pwspace-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = ctx.unique_name("sim2real-member")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")

    unspaced = "orchardlane"
    spaced = "orchard lane"

    got = _refusal(lambda: idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=unspaced, Permanent=True))
    assert got == ("InvalidPasswordException",
                   "Password does not conform to policy: Password must have symbol characters"), (
        f"a password with no symbol was answered {got!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=spaced,
                                Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "CONFIRMED", f"after a permanent password the user status was {status!r}"

    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": spaced},
    )
    assert "ChallengeName" not in auth, f"sign-in returned a challenge: {auth.get('ChallengeName')!r}"
    access = auth["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=access)["Username"]
    assert me == user, f"the issued access token resolves to {me!r}, expected {user!r}"

    got = _refusal(lambda: idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": unspaced},
    ))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the password minus its space was answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
