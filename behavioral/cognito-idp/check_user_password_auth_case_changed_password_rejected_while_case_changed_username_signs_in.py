"""user-password-auth-case-changed-password-rejected-while-case-changed-username-signs-in."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-password-auth-case-changed-password-rejected-while-case-changed-username-signs-in"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Mixed-Case-Kx4!pQ"
ALLOWED = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _reject(call):
    """``(code, message)`` of the error ``call`` raises; an accepted call fails the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the sign-in was accepted where a refusal was expected: {accepted!r}")


def _guarded(delete, *already_gone):
    def run_delete():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in already_gone:
                raise

    return run_delete


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """USER_PASSWORD_AUTH compares the password case-sensitively: the right password with its letter
    case swapped is refused as an incorrect password, while a case-swapped username signs in on a
    case-insensitive pool, and the refusal leaves the right password working.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwcase-"),
        UsernameConfiguration={"CaseSensitive": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-pwcase-app-"), ExplicitAuthFlows=ALLOWED
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_guarded(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app), "ResourceNotFoundException"
    ))

    handle = ctx.unique_name("casefold-").lower()
    idp.admin_create_user(UserPoolId=pool_id, Username=handle, MessageAction="SUPPRESS")
    ctx.on_cleanup(_guarded(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=handle),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=handle, Password=PASSPHRASE, Permanent=True)

    def sign_in(username: str, password: str):
        return idp.initiate_auth(
            ClientId=app,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )

    swapped = PASSPHRASE.swapcase()
    assert swapped != PASSPHRASE, f"the password {PASSPHRASE!r} has no letter whose case can change"
    got = _reject(lambda: sign_in(handle, swapped))
    want = ("NotAuthorizedException", "Incorrect username or password.")
    assert got == want, f"the case-swapped password answered {got!r}, expected {want!r}"

    upper = handle.upper()
    assert upper != handle, f"the username {handle!r} has no letter whose case can change"
    granted = sign_in(upper, PASSPHRASE)
    assert "ChallengeName" not in granted, f"the case-swapped username got challenge {granted.get('ChallengeName')!r}"
    profile = idp.get_user(AccessToken=granted["AuthenticationResult"]["AccessToken"])
    assert profile["Username"] == handle, (
        f"the case-swapped username resolved to {profile['Username']!r}, expected the stored {handle!r}"
    )

    exact = sign_in(handle, PASSPHRASE)
    assert "AuthenticationResult" in exact, f"the right password no longer signs in after the refusal: {exact!r}"
    record = idp.admin_get_user(UserPoolId=pool_id, Username=handle)
    assert record["UserStatus"] == "CONFIRMED" and record["Enabled"] is True, (
        f"the user ended {record['UserStatus']!r}, enabled {record['Enabled']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
