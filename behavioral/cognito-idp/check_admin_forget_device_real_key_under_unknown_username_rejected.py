"""admin-forget-device-real-key-under-unknown-username-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-forget-device-real-key-under-unknown-username-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_NO_DEVICE = "Device does not exist."


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *missing):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _positive_b64(nbytes: int) -> str:
    """Base64 of random bytes whose top bit is clear, read by the service as a positive integer."""
    raw = bytearray(secrets.token_bytes(nbytes))
    raw[0] &= 0x7F
    raw[0] |= 0x01
    return base64.b64encode(bytes(raw)).decode()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminForgetDevice of a user's confirmed device key under a username the pool never created is
    refused as an unknown device and forgets nothing; the owner's own forget then removes it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-fgd-"),
        DeletionProtection="INACTIVE",
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-owner-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
                            "ResourceNotFoundException"))

    owner = ctx.unique_name("sim2real-owner-")
    idp.admin_create_user(UserPoolId=pool_id, Username=owner, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda p=pool_id, u=owner: idp.admin_delete_user(UserPoolId=p, Username=u),
                            "UserNotFoundException", "ResourceNotFoundException"))
    password = f"Dv{secrets.token_hex(10)}!7a"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=owner, Password=password, Permanent=True)

    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": owner, "PASSWORD": password},
    )["AuthenticationResult"]
    metadata = signed_in.get("NewDeviceMetadata")
    assert metadata and metadata.get("DeviceKey"), (
        f"sign-in with device tracking on returned no new device; got keys {sorted(signed_in)!r}"
    )
    device_key = metadata["DeviceKey"]
    assert device_key.startswith(f"{ctx.region}_"), f"device key has the shape {device_key[:12]!r}..."
    idp.confirm_device(
        AccessToken=signed_in["AccessToken"],
        DeviceKey=device_key,
        DeviceSecretVerifierConfig={"PasswordVerifier": _positive_b64(64), "Salt": _positive_b64(16)},
        DeviceName="owner-laptop",
    )
    held = idp.admin_get_device(UserPoolId=pool_id, Username=owner, DeviceKey=device_key)["Device"]
    assert held["DeviceKey"] == device_key, "AdminGetDevice for the owner returned another device"

    stranger = ctx.unique_name("sim2real-nobody-")
    got = _refused(lambda: idp.admin_forget_device(UserPoolId=pool_id, Username=stranger, DeviceKey=device_key))
    assert got == ("ResourceNotFoundException", _NO_DEVICE), (
        f"AdminForgetDevice of the owner's key under a username the pool never created answered {got!r}"
    )

    kept = idp.admin_list_devices(UserPoolId=pool_id, Username=owner)["Devices"]
    assert [d["DeviceKey"] for d in kept] == [device_key], (
        f"after the refused forget the owner lists {len(kept)} device(s); expected the one confirmed"
    )

    idp.admin_forget_device(UserPoolId=pool_id, Username=owner, DeviceKey=device_key)
    after = _refused(lambda: idp.admin_get_device(UserPoolId=pool_id, Username=owner, DeviceKey=device_key))
    assert after == ("ResourceNotFoundException", _NO_DEVICE), (
        f"AdminGetDevice after the owner's own forget answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
