"""confirm-device-overlong-device-name-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-device-overlong-device-name-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_PASSWORD = "Kp4#vLw9-Tq"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quietly_gone(undo, *gone_codes: str):
    """A cleanup that tolerates only ``gone_codes`` and raises on any other error."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _verifier() -> dict:
    """A syntactically valid SRP verifier and salt for the device."""
    return {
        "PasswordVerifier": base64.b64encode(bytes(range(1, 33))).decode(),
        "Salt": base64.b64encode(bytes(range(40, 56))).decode(),
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """ConfirmDevice refuses a 1025-character DeviceName and leaves the device unconfirmed; the
    same call with 1024 characters confirms it and the name is stored verbatim.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devname-"),
        UserPoolTier="LITE",
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_quietly_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                 "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-name-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = "richard.roe"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True)

    result = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    assert "NewDeviceMetadata" in result, (
        f"sign-in on a device-tracking pool returned no NewDeviceMetadata: keys {sorted(result)!r}"
    )
    token = result["AccessToken"]
    device_key = result["NewDeviceMetadata"]["DeviceKey"]

    too_long = "d" * 1025
    got = _refusal(lambda: idp.confirm_device(
        AccessToken=token, DeviceKey=device_key,
        DeviceSecretVerifierConfig=_verifier(), DeviceName=too_long))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{too_long}' at 'deviceName' failed to satisfy "
        "constraint: Member must have length less than or equal to 1024",
    )
    assert got == want, (
        f"ConfirmDevice with a 1025-character name answered ({got[0]!r}, "
        f"<{len(got[1])} chars>), want ({want[0]!r}, <{len(want[1])} chars>)"
    )

    unconfirmed = _refusal(lambda: idp.get_device(AccessToken=token, DeviceKey=device_key))
    assert unconfirmed == ("ResourceNotFoundException", "Device does not exist."), (
        f"after the refused confirmation GetDevice answered {unconfirmed!r}"
    )

    longest = "d" * 1024
    confirmed = idp.confirm_device(
        AccessToken=token, DeviceKey=device_key,
        DeviceSecretVerifierConfig=_verifier(), DeviceName=longest)
    assert confirmed["UserConfirmationNecessary"] is False, (
        f"UserConfirmationNecessary was {confirmed['UserConfirmationNecessary']!r} on a pool "
        "that remembers every device"
    )

    device = idp.get_device(AccessToken=token, DeviceKey=device_key)["Device"]
    names = [a["Value"] for a in device["DeviceAttributes"] if a["Name"] == "device_name"]
    assert names == [longest], (
        f"GetDevice reports device_name values of lengths {[len(n) for n in names]!r}, want [1024]"
    )
    listed = idp.admin_list_devices(UserPoolId=pool_id, Username=username)["Devices"]
    assert [d["DeviceKey"] for d in listed] == [device_key], (
        f"AdminListDevices returned {len(listed)} device(s), want exactly the confirmed one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
