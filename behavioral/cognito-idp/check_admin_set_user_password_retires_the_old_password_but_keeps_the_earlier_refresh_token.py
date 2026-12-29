"""admin-set-user-password-retires-the-old-password-but-keeps-the-earlier-refresh-token."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-set-user-password-retires-the-old-password-but-keeps-the-earlier-refresh-token"
GROUP = "refresh-token"
SERVICES = ["cognito-idp"]

FIRST_PASSWORD = "Mq4!amber-Lantern-17"
SECOND_PASSWORD = "Rv9$quiet-Meadow-63"


def _keep_going(undo, *gone_codes: str):
    """Cleanup callable whose failure raises, except for the codes meaning already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A permanent AdminSetUserPassword makes ADMIN_USER_PASSWORD_AUTH refuse the replaced password and
    accept the new one, while a refresh token issued before the change still mints working tokens.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminSetUserPassword.html
    """
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pwset-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_keep_going(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                               "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool), (
        f"the user pool id (length {len(pool)}) is not the Region, an underscore and an alphanumeric suffix"
    )

    app_id = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-behav-pwset-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_keep_going(
        lambda p=pool, a=app_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=a),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[\w+]+", app_id), f"the app client id (length {len(app_id)}) is not word characters"

    person = ctx.unique_name("sim2real-pwset-user-")
    idp.admin_create_user(UserPoolId=pool, Username=person, MessageAction="SUPPRESS")
    ctx.on_cleanup(_keep_going(
        lambda p=pool, u=person: idp.admin_delete_user(UserPoolId=p, Username=u),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool, Username=person,
                                Password=FIRST_PASSWORD, Permanent=True)

    def sign_in(password: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool, ClientId=app_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": person, "PASSWORD": password},
        )

    before = sign_in(FIRST_PASSWORD).get("AuthenticationResult") or {}
    first_refresh = before.get("RefreshToken")
    assert isinstance(first_refresh, str) and first_refresh, f"the first sign-in returned keys {sorted(before)!r}"
    assert first_refresh != before.get("AccessToken"), "the first sign-in's refresh token equals its access token"

    idp.admin_set_user_password(UserPoolId=pool, Username=person,
                                Password=SECOND_PASSWORD, Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool, Username=person)["UserStatus"]
    assert status == "CONFIRMED", f"after a permanent password the user status is {status!r}"

    old = _refusal(lambda: sign_in(FIRST_PASSWORD))
    want = ("NotAuthorizedException", "Incorrect username or password.")
    assert old == want, f"signing in with the replaced password gave {old!r}, expected {want!r}"

    after = sign_in(SECOND_PASSWORD).get("AuthenticationResult") or {}
    assert after.get("AccessToken") and after.get("RefreshToken"), (
        f"the new password's sign-in returned keys {sorted(after)!r}"
    )
    assert after["RefreshToken"] != first_refresh, (
        "the sign-in after the password change returned the refresh token issued before it"
    )

    renewed = idp.initiate_auth(
        ClientId=app_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first_refresh},
    ).get("AuthenticationResult") or {}
    assert renewed.get("AccessToken") and renewed.get("IdToken"), (
        f"the pre-change refresh token returned keys {sorted(renewed)!r}, expected AccessToken and IdToken"
    )
    assert renewed["AccessToken"] not in (before["AccessToken"], after["AccessToken"]), (
        "the refresh returned an access token already issued at sign-in"
    )
    me = idp.get_user(AccessToken=renewed["AccessToken"])["Username"]
    assert me == person, "GetUser with the refreshed access token names another user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
