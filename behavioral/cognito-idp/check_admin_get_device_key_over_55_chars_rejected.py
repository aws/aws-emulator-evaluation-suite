"""admin-get-device-key-over-55-chars-rejected."""
from __future__ import annotations

import base64
import os

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-get-device-key-over-55-chars-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]


def _refused(call):
    """(code, message) of the error ``call`` raises; a call that is answered raises instead."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was answered instead of refused: {sorted(answer)!r}")


def _gone_ok(undo, *absent_codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _positive_b64(size: int) -> str:
    """Random bytes, top bit cleared so the verifier reads as a non-negative integer."""
    raw = bytearray(os.urandom(size))
    raw[0] &= 0x7F
    return base64.b64encode(bytes(raw)).decode("ascii")


def _key_of_length(region: str, total: int) -> str:
    """A device key in the documented `<region>_<hex>` form, padded to ``total`` characters."""
    head = f"{region}_"
    return head + ("0123456789abcdef" * 8)[: total - len(head)]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminGetDevice looks up a 55-character device key (not found) but refuses a 56-character
    and an empty one as invalid, while the user's own confirmed device is still returned.
    """
    idp = ctx.client("cognito-idp")
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devkey-"),
        UserPoolTier="LITE",
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-console",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    login = "mateo-jackson"
    word = f"Dk-{ctx.unique_name('')[:10]}-9q!R"
    idp.admin_create_user(UserPoolId=pool_id, Username=login, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=login, Password=word, Permanent=True)
    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": login, "PASSWORD": word},
    )["AuthenticationResult"]
    assert "NewDeviceMetadata" in signed_in, (
        f"sign-in with device tracking on returned keys {sorted(signed_in)!r}, no NewDeviceMetadata"
    )
    own_key = signed_in["NewDeviceMetadata"]["DeviceKey"]
    idp.confirm_device(
        AccessToken=signed_in["AccessToken"],
        DeviceKey=own_key,
        DeviceSecretVerifierConfig={"PasswordVerifier": _positive_b64(64), "Salt": _positive_b64(16)},
    )

    found = idp.admin_get_device(UserPoolId=pool_id, Username=login, DeviceKey=own_key)["Device"]
    assert found["DeviceKey"] == own_key, "the confirmed device came back under a different key"

    at_limit = _key_of_length(ctx.region, 55)
    got = _refused(
        lambda: idp.admin_get_device(UserPoolId=pool_id, Username=login, DeviceKey=at_limit)
    )
    assert got == ("ResourceNotFoundException", "Device does not exist."), (
        f"a well-formed 55-character key was answered with {got!r}"
    )

    over_limit = _key_of_length(ctx.region, 56)
    got = _refused(
        lambda: idp.admin_get_device(UserPoolId=pool_id, Username=login, DeviceKey=over_limit)
    )
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over_limit}' at 'deviceKey' failed to satisfy "
        "constraint: Member must have length less than or equal to 55",
    ), f"a 56-character key was answered with {got!r}"

    got = _refused(lambda: raw.admin_get_device(UserPoolId=pool_id, Username=login, DeviceKey=""))
    assert got == (
        "InvalidParameterException",
        "2 validation errors detected: Value '' at 'deviceKey' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1; Value '' at 'deviceKey' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [\\w-]+_[0-9a-f-]+",
    ), f"an empty key was answered with {got!r}"

    listed = idp.admin_list_devices(UserPoolId=pool_id, Username=login, Limit=60)["Devices"]
    keys = [d["DeviceKey"] for d in listed]
    assert keys == [own_key], f"the user lists {len(keys)} device(s); expected only its own one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
