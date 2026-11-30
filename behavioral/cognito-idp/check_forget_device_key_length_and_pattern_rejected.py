"""forget-device-key-length-and-pattern-rejected."""
from __future__ import annotations

import base64
import os
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forget-device-key-length-and-pattern-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_KEY_MAX = 55
_KEY_PATTERN = "[\\w-]+_[0-9a-f-]+"
_GONE = ("ResourceNotFoundException", "Device does not exist.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _positive_b64(size: int) -> str:
    """Random bytes whose leading bit is clear, so the big-endian integer they encode is positive."""
    raw = bytearray(os.urandom(size))
    raw[0] &= 0x7F
    return base64.b64encode(bytes(raw)).decode()


def _invalid(value: str, constraint: str) -> tuple:
    return (
        "InvalidParameterException",
        f"1 validation error detected: Value '{value}' at 'deviceKey' failed to satisfy "
        f"constraint: {constraint}",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ForgetDevice refuses a DeviceKey one character over 55 or off its pattern with
    InvalidParameterException and keeps the device remembered; a 55-character key is only not found.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-fgdev-pool-"),
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-fgdev-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-fgdev-user-")
    password = "Fg-" + base64.b32encode(os.urandom(10)).decode().lower() + "9#"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    token = signed_in["AccessToken"]
    device = signed_in.get("NewDeviceMetadata")
    assert device and device.get("DeviceKey"), (
        f"sign-in on a device-tracking pool returned no NewDeviceMetadata: {sorted(signed_in)!r}"
    )
    key = device["DeviceKey"]
    assert re.fullmatch(_KEY_PATTERN, key) and len(key) <= _KEY_MAX, (
        f"the issued DeviceKey has {len(key)} characters and matches {_KEY_PATTERN}: "
        f"{bool(re.fullmatch(_KEY_PATTERN, key))}; expected at most {_KEY_MAX} and a match"
    )
    idp.confirm_device(
        AccessToken=token,
        DeviceKey=key,
        DeviceSecretVerifierConfig={"PasswordVerifier": _positive_b64(64), "Salt": _positive_b64(16)},
        DeviceName="fgdev-laptop",
    )

    def remembered() -> list:
        return sorted(d["DeviceKey"] for d in idp.list_devices(AccessToken=token)["Devices"])

    assert remembered() == [key], f"the confirmed device is not listed: {remembered()!r}"

    at_limit = key + "0" * (_KEY_MAX - len(key))
    over_limit = at_limit + "0"
    off_pattern = key.replace("_", "-")

    got = _refusal(lambda: idp.forget_device(AccessToken=token, DeviceKey=over_limit))
    want = _invalid(over_limit, f"Member must have length less than or equal to {_KEY_MAX}")
    assert got == want, f"a {len(over_limit)}-character DeviceKey answered {got!r}, expected {want!r}"

    got = _refusal(lambda: idp.forget_device(AccessToken=token, DeviceKey=off_pattern))
    want = _invalid(off_pattern, f"Member must satisfy regular expression pattern: {_KEY_PATTERN}")
    assert got == want, f"a DeviceKey without its underscore answered {got!r}, expected {want!r}"

    # The 55-character neighbour passes validation and is looked up, so it answers not found.
    got = _refusal(lambda: idp.forget_device(AccessToken=token, DeviceKey=at_limit))
    assert got == _GONE, f"a {len(at_limit)}-character DeviceKey answered {got!r}, expected {_GONE!r}"

    assert remembered() == [key], f"refused ForgetDevice calls changed the device list: {remembered()!r}"
    attrs = {
        a["Name"]: a["Value"]
        for a in idp.get_device(AccessToken=token, DeviceKey=key)["Device"]["DeviceAttributes"]
    }
    assert attrs.get("device_name") == "fgdev-laptop", f"the device's attributes changed: {attrs!r}"

    idp.forget_device(AccessToken=token, DeviceKey=key)
    assert remembered() == [], f"the forgotten device is still listed: {remembered()!r}"
    got = _refusal(lambda: idp.get_device(AccessToken=token, DeviceKey=key))
    assert got == _GONE, f"GetDevice on the forgotten device answered {got!r}, expected {_GONE!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
