"""confirm-device-sign-bit-verifier-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-device-sign-bit-verifier-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_PASSWORD = "Hv3$tqW8!nZp2Lc"
_NEGATIVE_MESSAGE = "Found negative value for salt or password verifier."
# 256 bytes whose first byte has its high bit set: read as a signed big-endian integer it is < 0.
_HIGH_BIT = bytes([0x9C]) + bytes(range(1, 256))
_SALT = base64.b64encode(bytes([0x3A]) * 16).decode()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _device_keys(idp, pool_id: str, username: str) -> set[str]:
    keys: set[str] = set()
    kwargs = {"UserPoolId": pool_id, "Username": username, "Limit": 60}
    while True:
        page = idp.admin_list_devices(**kwargs)
        keys.update(d["DeviceKey"] for d in page.get("Devices", []))
        token = page.get("PaginationToken")
        if not token:
            return keys
        kwargs["PaginationToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """ConfirmDevice reads the verifier and salt as signed integers: a leading high bit is refused
    and leaves the device unremembered, while the same bytes behind a zero byte confirm it.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("signbit-"),
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": True,
        },
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    assert "NewDeviceMetadata" in signed_in, (
        f"a device-tracking pool issued no NewDeviceMetadata; keys were {sorted(signed_in)!r}"
    )
    token = signed_in["AccessToken"]
    device_key = signed_in["NewDeviceMetadata"]["DeviceKey"]
    key_shape = re.compile(re.escape(ctx.region) + r"_[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
    assert isinstance(device_key, str) and key_shape.fullmatch(device_key), (
        f"NewDeviceMetadata.DeviceKey should be '{ctx.region}_<uuid>' but was a "
        f"{type(device_key).__name__} of length {len(str(device_key))} shaped "
        f"{re.sub(r'[0-9a-f]', 'h', str(device_key).partition('_')[2])!r} after prefix "
        f"{str(device_key).partition('_')[0]!r}"
    )

    def confirm(verifier: str, salt: str, name: str):
        return idp.confirm_device(
            AccessToken=token, DeviceKey=device_key, DeviceName=name,
            DeviceSecretVerifierConfig={"PasswordVerifier": verifier, "Salt": salt},
        )

    got = _refusal(lambda: confirm(_b64(_HIGH_BIT), _SALT, "high-bit-verifier"))
    assert got == ("InvalidParameterException", _NEGATIVE_MESSAGE), (
        f"a verifier whose first byte is 0x9c was refused with {got!r}"
    )
    got = _refusal(lambda: confirm(_b64(b"\x00" + _HIGH_BIT), _b64(_HIGH_BIT[:16]), "high-bit-salt"))
    assert got == ("InvalidParameterException", _NEGATIVE_MESSAGE), (
        f"a salt whose first byte is 0x9c was refused with {got!r}"
    )
    listed = _device_keys(idp, pool_id, username)
    assert device_key not in listed, (
        f"the refused confirmations left the device among {len(listed)} listed device(s)"
    )

    confirmed = confirm(_b64(b"\x00" + _HIGH_BIT), _SALT, "zero-prefixed-verifier")
    assert confirmed.get("UserConfirmationNecessary") is True, (
        f"a prompt-only pool answered UserConfirmationNecessary="
        f"{confirmed.get('UserConfirmationNecessary')!r}"
    )
    device = idp.admin_get_device(UserPoolId=pool_id, Username=username,
                                  DeviceKey=device_key)["Device"]
    names = {a["Name"]: a["Value"] for a in device.get("DeviceAttributes", [])}
    assert names.get("device_name") == "zero-prefixed-verifier", (
        f"the confirmed device carries attributes {names!r}"
    )
    listed = _device_keys(idp, pool_id, username)
    assert device_key in listed, (
        f"the confirmed device is missing from {len(listed)} listed device(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
