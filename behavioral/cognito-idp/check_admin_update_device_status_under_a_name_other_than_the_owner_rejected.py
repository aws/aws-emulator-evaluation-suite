"""admin-update-device-status-under-a-name-other-than-the-owner-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-update-device-status-under-a-name-other-than-the-owner-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_SECRET = "Orchard-Lantern-58!vz"
_NO_DEVICE = ("ResourceNotFoundException", "Device does not exist.")
_NO_USER = ("UserNotFoundException", "User does not exist.")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(undo, *missing: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _verifier_b64(n_bytes: int) -> str:
    """Base64 of a positive big-endian integer, the form ConfirmDevice decodes its verifier from."""
    value = secrets.randbits(n_bytes * 8 - 1) | 1
    return base64.b64encode(value.to_bytes(n_bytes, "big")).decode("ascii")


def _state(idp, pool_id: str, user: str, key: str):
    """(remembered status, DeviceLastModifiedDate) of the device as AdminGetDevice reads it."""
    device = idp.admin_get_device(UserPoolId=pool_id, Username=user, DeviceKey=key)["Device"]
    attributes = {a["Name"]: a["Value"] for a in device.get("DeviceAttributes", [])}
    return attributes.get("dev:device_remembered_status"), device["DeviceLastModifiedDate"]


def _add_user(ctx, idp, pool_id: str, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _gone(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=name), "UserNotFoundException")
    )
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminUpdateDeviceStatus naming a device under an unknown username, or under another user,
    is refused as ResourceNotFoundException 'Device does not exist.' and leaves the owner's device
    as it was, while AdminListDevices refuses the unknown name as UserNotFoundException."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devstat-pool-"),
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": True,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-devstat-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _gone(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    owner = _add_user(ctx, idp, pool_id, "sim2real-devstat-owner-")
    other = _add_user(ctx, idp, pool_id, "sim2real-devstat-other-")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=owner, Password=_SECRET, Permanent=True)

    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": owner, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    device_key = (signed_in.get("NewDeviceMetadata") or {}).get("DeviceKey")
    assert device_key, f"sign-in on a device-tracking pool minted no device key: {sorted(signed_in)!r}"
    idp.confirm_device(
        AccessToken=signed_in["AccessToken"],
        DeviceKey=device_key,
        DeviceName="kitchen-tablet",
        DeviceSecretVerifierConfig={"PasswordVerifier": _verifier_b64(256), "Salt": _verifier_b64(16)},
    )

    # Positive control: the owner's own name updates the device.
    idp.admin_update_device_status(
        UserPoolId=pool_id, Username=owner, DeviceKey=device_key, DeviceRememberedStatus="remembered"
    )
    status_before, stamp_before = _state(idp, pool_id, owner, device_key)
    assert status_before == "remembered", f"the remembered device reads back status {status_before!r}"

    stranger = ctx.unique_name("sim2real-devstat-nobody-")
    unknown = _refusal(
        lambda: idp.admin_update_device_status(
            UserPoolId=pool_id, Username=stranger, DeviceKey=device_key,
            DeviceRememberedStatus="not_remembered",
        )
    )
    assert unknown == _NO_DEVICE, f"an unknown username on the owner's device answered {unknown!r}"

    foreign = _refusal(
        lambda: idp.admin_update_device_status(
            UserPoolId=pool_id, Username=other, DeviceKey=device_key,
            DeviceRememberedStatus="not_remembered",
        )
    )
    assert foreign == _NO_DEVICE, f"another user's name on the owner's device answered {foreign!r}"

    # The name really is unknown to the pool: a user-scoped read refuses it as a missing user.
    listed = _refusal(lambda: idp.admin_list_devices(UserPoolId=pool_id, Username=stranger))
    assert listed == _NO_USER, f"AdminListDevices for the unknown username answered {listed!r}"

    # Neither refusal touched the owner's device, nor gave the other user a device.
    status_after, stamp_after = _state(idp, pool_id, owner, device_key)
    assert status_after == "remembered", f"after the refused updates the device reads back {status_after!r}"
    assert stamp_after == stamp_before, (
        f"a refused update moved DeviceLastModifiedDate from {stamp_before!r} to {stamp_after!r}"
    )
    owned = [d["DeviceKey"] for d in idp.admin_list_devices(UserPoolId=pool_id, Username=owner)["Devices"]]
    assert owned == [device_key], f"the owner's device list after the refusals holds {len(owned)} key(s)"
    borrowed = idp.admin_list_devices(UserPoolId=pool_id, Username=other)["Devices"]
    assert borrowed == [], f"the other user lists {len(borrowed)} device(s) after the refused update"

    # The identical change under the owner's name is accepted: it flips the status and moves the stamp.
    idp.admin_update_device_status(
        UserPoolId=pool_id, Username=owner, DeviceKey=device_key, DeviceRememberedStatus="not_remembered"
    )
    status_final, stamp_final = _state(idp, pool_id, owner, device_key)
    assert status_final == "not_remembered", f"the accepted update left the device {status_final!r}"
    assert stamp_final > stamp_before, (
        f"the accepted update left DeviceLastModifiedDate at {stamp_final!r}, not after {stamp_before!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
