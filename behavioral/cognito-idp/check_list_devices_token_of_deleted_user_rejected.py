"""list-devices-token-of-deleted-user-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-devices-token-of-deleted-user-rejected"
GROUP = "devices"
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
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _signed_in_user(idp, pool_id: str, client_id: str, username: str) -> str:
    """Create a confirmed user with a permanent password and return its access token."""
    secret = f"Qz7!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=secret, Permanent=True
    )
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": secret},
    )
    return auth["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListDevices with the access token of a user deleted since sign-in fails with
    UserNotFoundException and its exact message, while a live user's token in the same pool
    still lists its (empty) device set.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ListDevices.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-devgone-"),
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": True,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="devices-reader",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    keeper = "keeper-" + uuid.uuid4().hex[:8]
    leaver = "leaver-" + uuid.uuid4().hex[:8]
    keeper_token = _signed_in_user(idp, pool_id, client_id, keeper)
    leaver_token = _signed_in_user(idp, pool_id, client_id, leaver)

    before = idp.list_devices(AccessToken=leaver_token)
    assert before["Devices"] == [], f"a fresh user listed devices {before['Devices']!r}"

    idp.admin_delete_user(UserPoolId=pool_id, Username=leaver)

    got = _refusal(lambda: idp.list_devices(AccessToken=leaver_token))
    assert got == ("UserNotFoundException", "User does not exist."), (
        f"ListDevices with a deleted user's token returned {got!r}"
    )

    gone = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=leaver))
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"AdminGetUser of the deleted user returned {gone!r}"
    )

    control = idp.list_devices(AccessToken=keeper_token)
    assert control["Devices"] == [], (
        f"the live user's ListDevices returned {control['Devices']!r}, expected an empty list"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
