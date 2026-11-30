"""disabled-user-access-token-stays-revoked-after-re-enable-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-user-access-token-stays-revoked-after-re-enable-rejected"
GROUP = "token-revocation"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Disabling a user refuses the access tokens already issued to them, and re-enabling restores
    sign-in without reviving those tokens; another user's token in the pool is unaffected.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-dis-tok-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-dis-tok-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username, bystander = "mary.major", "john.doe"
    passwords = {}
    for name in (username, bystander):
        passwords[name] = "Pw1!" + secrets.token_urlsafe(12)
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        ctx.on_cleanup(_teardown(
            lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n),
            "UserNotFoundException", "ResourceNotFoundException",
        ))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=passwords[name],
                                    Permanent=True)

    before = _sign_in(idp, pool_id, client_id, username, passwords[username])
    control = _sign_in(idp, pool_id, client_id, bystander, passwords[bystander])
    me = idp.get_user(AccessToken=before["AccessToken"])
    assert me["Username"] == username, f"GetUser on the fresh token named {me['Username']!r}"

    idp.admin_disable_user(UserPoolId=pool_id, Username=username)
    assert idp.admin_get_user(UserPoolId=pool_id, Username=username)["Enabled"] is False, (
        "AdminGetUser still reports Enabled after AdminDisableUser"
    )
    disabled = ("NotAuthorizedException", "User is disabled.")
    got = _refusal(lambda: idp.get_user(AccessToken=before["AccessToken"]))
    assert got == disabled, f"GetUser on a disabled user's token: expected {disabled!r}, got {got!r}"
    other = idp.get_user(AccessToken=control["AccessToken"])["Username"]
    assert other == bystander, (
        f"another user's token stopped resolving after the disable: GetUser named {other!r}"
    )

    idp.admin_enable_user(UserPoolId=pool_id, Username=username)
    assert idp.admin_get_user(UserPoolId=pool_id, Username=username)["Enabled"] is True, (
        "AdminGetUser still reports disabled after AdminEnableUser"
    )
    revoked = ("NotAuthorizedException", "Access Token has been revoked")
    got = _refusal(lambda: idp.get_user(AccessToken=before["AccessToken"]))
    assert got == revoked, (
        f"GetUser on the pre-disable token after re-enable: expected {revoked!r}, got {got!r}"
    )

    after = _sign_in(idp, pool_id, client_id, username, passwords[username])
    assert after["AccessToken"] and after["AccessToken"] != before["AccessToken"], (
        "sign-in after re-enable returned no new access token"
    )
    other = idp.get_user(AccessToken=control["AccessToken"])["Username"]
    assert other == bystander, f"the other user's token resolved to {other!r} at the end"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
