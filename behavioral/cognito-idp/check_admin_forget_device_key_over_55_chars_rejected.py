"""admin-forget-device-key-over-55-chars-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-forget-device-key-over-55-chars-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

KEY_MAX = 55


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(got)!r}")


def _verifier_bytes(size: int) -> str:
    """Base64 of random bytes read as a non-negative big integer, as a device verifier must be."""
    blob = bytearray(secrets.token_bytes(size))
    blob[0] &= 0x7F
    return base64.b64encode(bytes(blob)).decode()


def _device_keys(idp, pool_id: str, username: str) -> set[str]:
    keys: set[str] = set()
    kwargs = {"UserPoolId": pool_id, "Username": username}
    while True:
        page = idp.admin_list_devices(**kwargs)
        keys.update(d["DeviceKey"] for d in page["Devices"])
        if not page.get("PaginationToken"):
            return keys
        kwargs["PaginationToken"] = page["PaginationToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminForgetDevice refuses a 56-character DeviceKey as a length violation and leaves the device
    remembered; a 55-character key reaches the device lookup, and the real key forgets the device.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-fgtdev-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-holder-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException"))
    password = "Dv2#" + secrets.token_urlsafe(12)
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    tokens = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    assert "NewDeviceMetadata" in tokens, (
        f"a first sign-in with device tracking on returned no NewDeviceMetadata: {sorted(tokens)!r}")
    device_key = tokens["NewDeviceMetadata"]["DeviceKey"]
    idp.confirm_device(
        AccessToken=tokens["AccessToken"],
        DeviceKey=device_key,
        DeviceName="bench-laptop",
        DeviceSecretVerifierConfig={"PasswordVerifier": _verifier_bytes(64),
                                    "Salt": _verifier_bytes(16)},
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_forget_device(UserPoolId=pool_id, Username=username,
                                        DeviceKey=device_key),
        "ResourceNotFoundException"))
    assert _device_keys(idp, pool_id, username) == {device_key}, (
        "the confirmed device is not the one device AdminListDevices reports")

    filler = f"{ctx.region}_"
    too_long = filler + "a" * (KEY_MAX + 1 - len(filler))
    code, message = _refusal(lambda: idp.admin_forget_device(
        UserPoolId=pool_id, Username=username, DeviceKey=too_long))
    assert (code, message) == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{too_long}' at 'deviceKey' failed to satisfy "
        f"constraint: Member must have length less than or equal to {KEY_MAX}",
    ), f"a {len(too_long)}-character DeviceKey gave {code!r}: {message!r}"

    kept = idp.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    assert kept["Device"]["DeviceKey"] == device_key, (
        "AdminGetDevice no longer returns the device after the refused forget")

    at_limit = filler + "b" * (KEY_MAX - len(filler))
    code, message = _refusal(lambda: idp.admin_forget_device(
        UserPoolId=pool_id, Username=username, DeviceKey=at_limit))
    assert (code, message) == ("ResourceNotFoundException", "Device does not exist."), (
        f"a well-formed {len(at_limit)}-character key of no device gave {code!r}: {message!r}")

    idp.admin_forget_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    assert _device_keys(idp, pool_id, username) == set(), (
        "AdminListDevices still reports a device after AdminForgetDevice on its real key")
    code, message = _refusal(lambda: idp.admin_get_device(
        UserPoolId=pool_id, Username=username, DeviceKey=device_key))
    assert (code, message) == ("ResourceNotFoundException", "Device does not exist."), (
        f"AdminGetDevice on the forgotten device gave {code!r}: {message!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
