"""access-token-of-a-disabled-user-rejected-by-get-user."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-token-of-a-disabled-user-rejected-by-get-user"
GROUP = "token-revocation"
SERVICES = ["cognito-idp"]

_PASSWORD = "Disable-Token-Probe-7"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(got)!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """AdminDisableUser revokes the access tokens the user already holds: GetUser refuses them while
    a second user's token keeps working, and re-enabling needs a fresh sign-in to get a usable token.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-distok-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-distok-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    def make_user(prefix: str) -> str:
        name = ctx.unique_name(prefix)
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=name, Password=_PASSWORD, Permanent=True
        )
        return name

    def access_token(name: str) -> str:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": _PASSWORD},
        )["AuthenticationResult"]["AccessToken"]

    target = make_user("sim2real-behav-distok-a-")
    bystander = make_user("sim2real-behav-distok-b-")
    held = access_token(target)
    other = access_token(bystander)
    for token, name in ((held, target), (other, bystander)):
        who = idp.get_user(AccessToken=token)["Username"]
        assert who == name, f"a fresh token resolved {who!r}, expected {name!r}"

    idp.admin_disable_user(UserPoolId=pool_id, Username=target)
    state = idp.admin_get_user(UserPoolId=pool_id, Username=target)
    assert (state["Enabled"], state["UserStatus"]) == (False, "CONFIRMED"), (
        f"after AdminDisableUser (Enabled, UserStatus) is {(state['Enabled'], state['UserStatus'])!r}"
    )

    got = _refusal(lambda: idp.get_user(AccessToken=held))
    expected = ("NotAuthorizedException", "User is disabled.")
    assert got == expected, f"GetUser with the disabled user's token answered {got!r}, expected {expected!r}"
    who = idp.get_user(AccessToken=other)["Username"]
    assert who == bystander, f"the other user's token stopped resolving: got {who!r}"

    idp.admin_enable_user(UserPoolId=pool_id, Username=target)
    assert idp.admin_get_user(UserPoolId=pool_id, Username=target)["Enabled"] is True, (
        "AdminGetUser does not report the user enabled after AdminEnableUser"
    )
    got = _refusal(lambda: idp.get_user(AccessToken=held))
    revoked = ("NotAuthorizedException", "Access Token has been revoked")
    assert got == revoked, f"the pre-disable token after re-enabling answered {got!r}, expected {revoked!r}"
    who = idp.get_user(AccessToken=access_token(target))["Username"]
    assert who == target, f"a fresh token after re-enabling resolved {who!r}, expected {target!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
