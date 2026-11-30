"""forget-device-after-user-deleted-rejected."""
from __future__ import annotations

import base64
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forget-device-after-user-deleted-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_PASSWORD = "Qx7!vLm2#Rt9-pW"
_GONE = "User does not exist."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _guarded(undo, *gone_codes):
    """Cleanup running ``undo``; only the resource's own not-found codes are swallowed."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _positive_int_bytes(n: int) -> str:
    """Base64 of n random bytes read as a positive big-endian integer (top bit clear)."""
    raw = bytearray(secrets.token_bytes(n))
    raw[0] = (raw[0] & 0x7F) | 0x01
    return base64.b64encode(bytes(raw)).decode()


def _sign_in_and_remember(idp, pool_id, client_id, username):
    """Create a confirmed user, sign in, confirm the new device; return (token, device key)."""
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS", TemporaryPassword=_PASSWORD
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )
    result = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    assert "NewDeviceMetadata" in result, (
        f"sign-in with device tracking on returned no NewDeviceMetadata; keys {sorted(result)!r}"
    )
    token = result["AccessToken"]
    device_key = result["NewDeviceMetadata"]["DeviceKey"]
    idp.confirm_device(
        AccessToken=token,
        DeviceKey=device_key,
        DeviceName="laptop",
        DeviceSecretVerifierConfig={
            "PasswordVerifier": _positive_int_bytes(256),
            "Salt": _positive_int_bytes(16),
        },
    )
    return token, device_key


def _device_keys(idp, token):
    """Every device key ListDevices returns for the signed-in user, across pages."""
    keys, page = [], {}
    while True:
        answer = idp.list_devices(AccessToken=token, Limit=60, **page)
        keys.extend(d["DeviceKey"] for d in answer.get("Devices", []))
        if not answer.get("PaginationToken"):
            return keys
        page = {"PaginationToken": answer["PaginationToken"]}


def _wait_for(read, done, budget_s, what):
    """Poll ``read`` until ``done`` holds; raise naming ``what`` with the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ForgetDevice with the access token of a user who has since been deleted is refused with
    UserNotFoundException, while a live user's identical call removes the remembered device.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-devgone-"),
        UserPoolTags={"sim2real": "forget-device-after-user-deleted"},
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _guarded(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    departed = ctx.unique_name("departed-")
    departed_token, departed_key = _sign_in_and_remember(idp, pool_id, client_id, departed)
    staying = ctx.unique_name("staying-")
    staying_token, staying_key = _sign_in_and_remember(idp, pool_id, client_id, staying)

    listed = _wait_for(
        lambda: _device_keys(idp, departed_token),
        lambda keys: departed_key in keys,
        30,
        "the confirmed device appearing in ListDevices",
    )
    assert staying_key not in listed, "one user's ListDevices named another user's device"

    idp.admin_delete_user(UserPoolId=pool_id, Username=departed)
    lookup = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=departed))
    assert lookup == ("UserNotFoundException", _GONE), (
        f"AdminGetUser of the deleted user answered {lookup!r}, expected UserNotFoundException {_GONE!r}"
    )

    refused = _refusal(
        lambda: idp.forget_device(AccessToken=departed_token, DeviceKey=departed_key)
    )
    assert refused == ("UserNotFoundException", _GONE), (
        f"ForgetDevice for a deleted user answered {refused!r}, "
        f"expected ('UserNotFoundException', {_GONE!r})"
    )

    idp.forget_device(AccessToken=staying_token, DeviceKey=staying_key)
    remaining = _wait_for(
        lambda: _device_keys(idp, staying_token),
        lambda keys: staying_key not in keys,
        30,
        "the forgotten device leaving ListDevices",
    )
    assert remaining == [], f"the live user still lists devices {remaining!r} after ForgetDevice"
    after = _refusal(lambda: idp.get_device(AccessToken=staying_token, DeviceKey=staying_key))
    assert after == ("ResourceNotFoundException", "Device does not exist."), (
        f"GetDevice on the forgotten device answered {after!r}, "
        "expected ('ResourceNotFoundException', 'Device does not exist.')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
