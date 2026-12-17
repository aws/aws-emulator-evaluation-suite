"""update-device-status-token-outlives-user-to-unconfirmed-namesake-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-device-status-token-outlives-user-to-unconfirmed-namesake-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_HANDLE = "handset-holder"
_REMEMBER_ATTR = "dev:device_remembered_status"


def _gone_ok(undo, *not_found: str):
    """Wrap ``undo`` as a cleanup that tolerates only the listed not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _go


def _refused(call):
    """The (code, message) a refused ``call`` carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _srp_values(seed: str) -> dict:
    """A device verifier and salt whose big-endian values are positive (leading byte below 0x80)."""
    digest = hashlib.sha256(seed.encode()).digest()
    return {
        "PasswordVerifier": base64.b64encode(b"\x2a" + digest * 8).decode(),
        "Salt": base64.b64encode(b"\x15" + digest[:15]).decode(),
    }


def _sign_in(idp, app_id: str, password: str) -> tuple:
    """(access token, new device key) for a password sign-in by the user named ``_HANDLE``."""
    result = idp.initiate_auth(
        ClientId=app_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _HANDLE, "PASSWORD": password},
    )["AuthenticationResult"]
    device = result.get("NewDeviceMetadata") or {}
    assert device.get("DeviceKey"), f"a pool that tracks devices issued no device key: {device!r}"
    return result["AccessToken"], device["DeviceKey"]


def _remembered_status(idp, pool_id: str, device_key: str) -> str:
    attrs = idp.admin_get_device(
        UserPoolId=pool_id, Username=_HANDLE, DeviceKey=device_key
    )["Device"]["DeviceAttributes"]
    return {a["Name"]: a["Value"] for a in attrs}.get(_REMEMBER_ATTR)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateDeviceStatus with a token from a deleted user refuses with UserNotConfirmedException
    once the username is signed up again unconfirmed, and the new user gains no device from it.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_UpdateDeviceStatus.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devstat-"),
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": True,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-devstat-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    secret = "Dv7!" + ctx.unique_name("k")[-12:] + "xQ"
    idp.admin_create_user(UserPoolId=pool_id, Username=_HANDLE, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=_HANDLE, Password=secret, Permanent=True)
    old_token, old_device = _sign_in(idp, app_id, secret)
    confirmed = idp.confirm_device(
        AccessToken=old_token, DeviceKey=old_device,
        DeviceSecretVerifierConfig=_srp_values(old_device), DeviceName="first-handset",
    )
    assert confirmed["UserConfirmationNecessary"] is True, (
        f"a prompt-only pool should ask the user to remember the device, got {confirmed!r}"
    )

    # Positive control: the device owner's own token sets the remembered status.
    idp.update_device_status(AccessToken=old_token, DeviceKey=old_device, DeviceRememberedStatus="remembered")
    status = _remembered_status(idp, pool_id, old_device)
    assert status == "remembered", f"the owner's status update read back as {status!r}"

    idp.admin_delete_user(UserPoolId=pool_id, Username=_HANDLE)
    idp.sign_up(ClientId=app_id, Username=_HANDLE, Password=secret)
    state = idp.admin_get_user(UserPoolId=pool_id, Username=_HANDLE)["UserStatus"]
    assert state == "UNCONFIRMED", f"the re-registered username is in state {state!r}"

    got = _refused(lambda: idp.update_device_status(
        AccessToken=old_token, DeviceKey=old_device, DeviceRememberedStatus="not_remembered"))
    assert got == ("UserNotConfirmedException", "User is not confirmed."), (
        f"a token of the deleted user, used against its unconfirmed namesake, answered {got!r}"
    )
    devices = idp.admin_list_devices(UserPoolId=pool_id, Username=_HANDLE)["Devices"]
    assert devices == [], f"the unconfirmed namesake holds {len(devices)} device(s) after the refusal"

    # Once confirmed, the namesake's own token and device take the same update.
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=_HANDLE)
    new_token, new_device = _sign_in(idp, app_id, secret)
    idp.confirm_device(
        AccessToken=new_token, DeviceKey=new_device,
        DeviceSecretVerifierConfig=_srp_values(new_device), DeviceName="second-handset",
    )
    idp.update_device_status(AccessToken=new_token, DeviceKey=new_device, DeviceRememberedStatus="remembered")
    status = _remembered_status(idp, pool_id, new_device)
    assert status == "remembered", f"the confirmed namesake's status update read back as {status!r}"
    keys = sorted(d["DeviceKey"] == new_device for d in
                  idp.admin_list_devices(UserPoolId=pool_id, Username=_HANDLE)["Devices"])
    assert keys == [True], f"the namesake's device list matched its own device as {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
