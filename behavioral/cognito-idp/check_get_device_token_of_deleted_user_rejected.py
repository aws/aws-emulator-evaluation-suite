"""get-device-token-of-deleted-user-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-device-token-of-deleted-user-rejected"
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


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _positive_b64(size: int) -> str:
    """Base64 of ``size`` random bytes read as a positive big-endian integer (high bit clear)."""
    raw = bytes([0x40 | secrets.randbelow(0x40)]) + secrets.token_bytes(size - 1)
    return base64.b64encode(raw).decode()


def _enrol_with_device(ctx, cip, pool_id: str, client_id: str, username: str, password: str):
    """Create ``username``, sign in once and confirm the device that sign-in registered."""
    cip.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: cip.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    cip.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    result = cip.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    device_key = result["NewDeviceMetadata"]["DeviceKey"]
    cip.confirm_device(
        AccessToken=result["AccessToken"],
        DeviceKey=device_key,
        DeviceName=f"{username}-laptop",
        DeviceSecretVerifierConfig={
            "PasswordVerifier": _positive_b64(32),
            "Salt": _positive_b64(16),
        },
    )
    return result["AccessToken"], device_key


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once its user is deleted, a still-unexpired access token cannot read the user's device:
    GetDevice answers UserNotFoundException, while another user's token reads its own device.
    """
    cip = ctx.client("cognito-idp")
    password = "Gd1-" + secrets.token_urlsafe(18)

    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-device-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: cip.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cip.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    gone_token, gone_key = _enrol_with_device(ctx, cip, pool_id, client_id, "leaving-user", password)
    kept_token, kept_key = _enrol_with_device(ctx, cip, pool_id, client_id, "staying-user", password)

    device = cip.get_device(AccessToken=gone_token, DeviceKey=gone_key)["Device"]
    assert device["DeviceKey"] == gone_key, (
        f"GetDevice returned key {device['DeviceKey']!r}, not the confirmed device"
    )
    names = {a["Name"]: a["Value"] for a in device.get("DeviceAttributes", [])}
    assert names.get("device_name") == "leaving-user-laptop", (
        f"device_name attribute was {names.get('device_name')!r}"
    )

    cip.admin_delete_user(UserPoolId=pool_id, Username="leaving-user")

    got = _refusal(lambda: cip.get_device(AccessToken=gone_token, DeviceKey=gone_key))
    want = ("UserNotFoundException", "User does not exist.", 400)
    assert got == want, f"GetDevice with the deleted user's token answered {got!r}, want {want!r}"

    lookup = _refusal(lambda: cip.admin_get_user(UserPoolId=pool_id, Username="leaving-user"))
    assert lookup == want, f"AdminGetUser of the deleted user answered {lookup!r}, want {want!r}"

    kept = cip.get_device(AccessToken=kept_token, DeviceKey=kept_key)["Device"]
    assert kept["DeviceKey"] == kept_key, (
        f"the remaining user's token read key {kept['DeviceKey']!r}, not its own device"
    )
    listed = cip.admin_list_devices(UserPoolId=pool_id, Username="staying-user")["Devices"]
    assert [d["DeviceKey"] for d in listed] == [kept_key], (
        f"the remaining user's device list holds {len(listed)} device(s), expected only its own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
