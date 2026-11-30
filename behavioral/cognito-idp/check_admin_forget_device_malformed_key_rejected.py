"""admin-forget-device-malformed-key-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-forget-device-malformed-key-rejected"
GROUP = "input-validation"
SERVICES = ["cognito-idp"]

# No underscore separates a region from a hex id, so the key pattern cannot match it.
_MALFORMED_KEY = "sim2real.device.key"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _b64_positive(n: int) -> str:
    """Random bytes whose top bit is clear, so they read as a non-negative big integer."""
    raw = bytearray(secrets.token_bytes(n))
    raw[0] &= 0x7F
    return base64.b64encode(bytes(raw)).decode()


def _device_keys(idp, pool_id: str, username: str) -> set[str]:
    keys: set[str] = set()
    kwargs = {"UserPoolId": pool_id, "Username": username, "Limit": 60}
    for _ in range(10):
        page = idp.admin_list_devices(**kwargs)
        keys.update(d["DeviceKey"] for d in page["Devices"])
        if not page.get("PaginationToken"):
            return keys
        kwargs["PaginationToken"] = page["PaginationToken"]
    raise AssertionError("AdminListDevices did not finish paginating within 10 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminForgetDevice refuses a DeviceKey outside its pattern with InvalidParameterException
    and leaves the user's tracked device in place; the key sign-in minted forgets that device.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-fdev-"),
        UserPoolTier="LITE",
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
        UserPoolId=pool_id, ClientName="fdev-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = "device-holder"
    password = "Dv7#" + secrets.token_hex(8) + "aZ"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    result = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    device = result.get("NewDeviceMetadata")
    assert device, f"sign-in with device tracking returned no NewDeviceMetadata: {sorted(result)!r}"
    device_key = device["DeviceKey"]
    idp.confirm_device(
        AccessToken=result["AccessToken"], DeviceKey=device_key,
        DeviceSecretVerifierConfig={"PasswordVerifier": _b64_positive(64), "Salt": _b64_positive(16)},
        DeviceName="sim2real-device",
    )
    assert device_key in _device_keys(idp, pool_id, username), (
        "the confirmed device is missing from AdminListDevices"
    )

    try:
        idp.admin_forget_device(UserPoolId=pool_id, Username=username, DeviceKey=_MALFORMED_KEY)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError("AdminForgetDevice accepted a DeviceKey outside its pattern")
    assert code == "InvalidParameterException", f"a malformed DeviceKey gave {code!r}"
    expected = (
        f"1 validation error detected: Value '{_MALFORMED_KEY}' at 'deviceKey' failed to satisfy "
        r"constraint: Member must satisfy regular expression pattern: [\w-]+_[0-9a-f-]+"
    )
    assert message == expected, f"a malformed DeviceKey gave message {message!r}"
    assert device_key in _device_keys(idp, pool_id, username), (
        "the refused AdminForgetDevice removed the user's device"
    )

    idp.admin_forget_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    assert device_key not in _device_keys(idp, pool_id, username), (
        "the device is still listed after AdminForgetDevice with its minted key"
    )
    try:
        idp.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("AdminGetDevice still returns the forgotten device")
    assert gone == ("ResourceNotFoundException", "Device does not exist."), (
        f"reading the forgotten device gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
