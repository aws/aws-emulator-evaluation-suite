"""update-device-status-while-password-reset-required-rejected."""
from __future__ import annotations

import base64
import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-device-status-while-password-reset-required-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_PASSWORD = "Tracked-Device-7q"
_MAILBOX = "success@simulator.amazonses.com"
# identifier patterns the API model declares for these types
_POOL_ID = re.compile(r"[\w-]{1,54}_[0-9a-zA-Z]+")
_CLIENT_ID = re.compile(r"[\w+]{1,128}")
_DEVICE_KEY = re.compile(r"[\w-]{1,54}_[0-9a-f-]+")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(fn, *codes):
    """Cleanup wrapper: run ``fn``; only the listed not-found codes count as already gone."""

    def run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run


def _verifier_config(device_key: str) -> dict:
    """A deterministic salt and verifier blob for ConfirmDevice, derived from the device key."""
    seed = hashlib.sha256(device_key.encode()).digest()
    blob = b"".join(hashlib.sha256(seed + bytes([i])).digest() for i in range(12))
    # both are read as signed big-endian integers, so a leading 0x01 keeps them positive
    return {
        "PasswordVerifier": base64.b64encode(b"\x01" + blob).decode(),
        "Salt": base64.b64encode(b"\x01" + seed[:15]).decode(),
    }


def _shaped(label: str, value, pattern: re.Pattern) -> str:
    """Return ``value`` once it is a string matching ``pattern``; only its length is reported."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"{label} is not well formed: {type(value).__name__} of length {len(str(value))}"
    )
    return value


def _remembered_status(cip, pool_id: str, username: str, device_key: str) -> str:
    device = cip.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    attrs = {a["Name"]: a["Value"] for a in device["Device"]["DeviceAttributes"]}
    assert "dev:device_remembered_status" in attrs, (
        f"AdminGetDevice carried no dev:device_remembered_status attribute: {sorted(attrs)!r}"
    )
    return attrs["dev:device_remembered_status"]


def _sign_in(cip, pool_id: str, client_id: str, username: str) -> dict:
    return cip.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateDeviceStatus with a token issued before AdminResetUserPassword is refused with
    PasswordResetRequiredException, the device's remembered status is unchanged, and the same
    update succeeds once the user has a permanent password again.
    """
    cip = ctx.client("cognito-idp")

    pool = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devreset-"),
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": True,
        },
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    ctx.on_cleanup(_gone(lambda: cip.delete_user_pool(UserPoolId=pool["Id"]),
                         "ResourceNotFoundException"))
    pool_id = _shaped("the created user pool id", pool.get("Id"), _POOL_ID)

    client = cip.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-devreset-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id = _shaped("the created app client id", client.get("ClientId"), _CLIENT_ID)

    username = ctx.unique_name("sim2real-devuser-")
    cip.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": _MAILBOX},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    cip.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    first = _sign_in(cip, pool_id, client_id, username)
    assert "NewDeviceMetadata" in first, (
        f"sign-in on a device-tracking pool returned no NewDeviceMetadata: {sorted(first)!r}"
    )
    device_key = _shaped("the new device key", first["NewDeviceMetadata"].get("DeviceKey"),
                         _DEVICE_KEY)
    token = first["AccessToken"]
    cip.confirm_device(
        AccessToken=token,
        DeviceKey=device_key,
        DeviceSecretVerifierConfig=_verifier_config(device_key),
        DeviceName="sim2real-laptop",
    )

    # positive control: the pre-reset token may remember the device
    cip.update_device_status(
        AccessToken=token, DeviceKey=device_key, DeviceRememberedStatus="remembered"
    )
    before = _remembered_status(cip, pool_id, username, device_key)
    assert before == "remembered", f"device status after remembering it was {before!r}"

    cip.admin_reset_user_password(UserPoolId=pool_id, Username=username)
    status = cip.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "RESET_REQUIRED", f"user status after AdminResetUserPassword was {status!r}"

    got = _refusal(lambda: cip.update_device_status(
        AccessToken=token, DeviceKey=device_key, DeviceRememberedStatus="not_remembered"
    ))
    assert got == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"UpdateDeviceStatus for a RESET_REQUIRED user answered {got!r}"
    )
    held = _remembered_status(cip, pool_id, username, device_key)
    assert held == "remembered", f"the refused update still changed the device status to {held!r}"

    # restore: a permanent password returns the user to CONFIRMED and a fresh token
    cip.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )
    status = cip.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", f"user status after a permanent password was {status!r}"
    fresh = _sign_in(cip, pool_id, client_id, username)["AccessToken"]

    cip.update_device_status(
        AccessToken=fresh, DeviceKey=device_key, DeviceRememberedStatus="not_remembered"
    )
    after = _remembered_status(cip, pool_id, username, device_key)
    assert after == "not_remembered", f"device status after the restored update was {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
