"""update-device-status-deleted-user-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-device-status-deleted-user-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_SECRET = "Vb4-marigold-Harbor2"
# ConfirmDevice stores the SRP verifier and salt as given; fixed bytes keep the request stable.
_VERIFIER = base64.b64encode(bytes(range(64))).decode()
_SALT = base64.b64encode(bytes(range(16))).decode()


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _member_with_device(ctx, idp, pool_id: str, client_id: str, label: str):
    """A confirmed user signed in once, with the device key that sign-in issued confirmed."""
    username = ctx.unique_name(f"{label}-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    result = out.get("AuthenticationResult")
    assert result is not None, f"sign-in returned a challenge instead of tokens: {out!r}"
    meta = result.get("NewDeviceMetadata")
    assert meta and meta.get("DeviceKey"), (
        f"a pool tracking devices issued no new device key on first sign-in: {sorted(result)!r}"
    )
    token, device_key = result["AccessToken"], meta["DeviceKey"]
    confirmed = idp.confirm_device(
        AccessToken=token,
        DeviceKey=device_key,
        DeviceName="laptop",
        DeviceSecretVerifierConfig={"PasswordVerifier": _VERIFIER, "Salt": _SALT},
    )
    assert confirmed["UserConfirmationNecessary"] is True, (
        f"an opt-in pool answered UserConfirmationNecessary={confirmed['UserConfirmationNecessary']!r}"
    )
    return username, token, device_key


def _remembered(idp, pool_id: str, username: str, device_key: str):
    device = idp.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    attrs = {a["Name"]: a["Value"] for a in device["Device"]["DeviceAttributes"]}
    return attrs.get("dev:device_remembered_status")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """After AdminDeleteUser, the deleted user's still-unexpired access token cannot update its device
    status (UserNotFoundException), while a second user's token in the same pool updates its own
    device and the change reads back."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uds-gone-"),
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
        ClientName="device-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    kept_user, kept_token, kept_key = _member_with_device(ctx, idp, pool_id, client_id, "stays")
    gone_user, gone_token, gone_key = _member_with_device(ctx, idp, pool_id, client_id, "leaves")

    # Positive control before the delete: the doomed user's own token works on its own device.
    status = _remembered(idp, pool_id, gone_user, gone_key)
    assert status == "not_remembered", (
        f"an opt-in pool's newly confirmed device read {status!r} before any status update"
    )
    idp.update_device_status(
        AccessToken=gone_token, DeviceKey=gone_key, DeviceRememberedStatus="remembered"
    )
    status = _remembered(idp, pool_id, gone_user, gone_key)
    assert status == "remembered", f"the device read back as {status!r} after marking it remembered"

    idp.admin_delete_user(UserPoolId=pool_id, Username=gone_user)

    refused = _refusal(lambda: idp.update_device_status(
        AccessToken=gone_token, DeviceKey=gone_key, DeviceRememberedStatus="not_remembered"))
    assert refused == ("UserNotFoundException", "User does not exist."), (
        f"UpdateDeviceStatus with a deleted user's token answered {refused!r}"
    )

    lookup = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=gone_user))
    assert lookup == ("UserNotFoundException", "User does not exist."), (
        f"the refused call left the deleted user readable: {lookup!r}"
    )

    # Twin control after the delete: the other user's token updates its device in both directions.
    status = _remembered(idp, pool_id, kept_user, kept_key)
    assert status == "not_remembered", (
        f"the surviving user's newly confirmed device read {status!r} before any status update"
    )
    idp.update_device_status(
        AccessToken=kept_token, DeviceKey=kept_key, DeviceRememberedStatus="remembered"
    )
    status = _remembered(idp, pool_id, kept_user, kept_key)
    assert status == "remembered", f"the surviving user's device read back as {status!r}"
    idp.update_device_status(
        AccessToken=kept_token, DeviceKey=kept_key, DeviceRememberedStatus="not_remembered"
    )
    status = _remembered(idp, pool_id, kept_user, kept_key)
    assert status == "not_remembered", f"the surviving user's device read back as {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
