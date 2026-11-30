"""confirm-device-salt-over-131072-chars-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-device-salt-over-131072-chars-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _undo(action, *gone: str):
    """A cleanup running ``action()`` that treats only the ``gone`` codes as already deleted."""

    def run_undo() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ConfirmDevice refuses a verifier whose Salt exceeds 131072 characters and remembers nothing,
    so the same device key then confirms with a legal salt and is readable as a tracked device.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devsalt-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = "paulo.santos"
    password = "Pw1!" + ctx.unique_name("x")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_undo(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                         "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    assert "NewDeviceMetadata" in auth, (
        f"a sign-in to a device-tracking pool returned no NewDeviceMetadata: {sorted(auth)!r}"
    )
    device_key = auth["NewDeviceMetadata"]["DeviceKey"]
    token = auth["AccessToken"]
    verifier = base64.b64encode(bytes(range(1, 129))).decode("ascii")

    too_long = "s" * 131073
    got = _refusal(lambda: idp.confirm_device(
        AccessToken=token, DeviceKey=device_key, DeviceName="laptop",
        DeviceSecretVerifierConfig={"PasswordVerifier": verifier, "Salt": too_long},
    ))
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{too_long}' at 'deviceSecretVerifierConfig.salt' "
        "failed to satisfy constraint: Member must have length less than or equal to 131072",
    ), f"a 131073-character Salt was refused as {got[0]!r}, message ending {got[1][-200:]!r}"

    salt = base64.b64encode(bytes(range(16))).decode("ascii")
    confirmed = idp.confirm_device(
        AccessToken=token, DeviceKey=device_key, DeviceName="laptop",
        DeviceSecretVerifierConfig={"PasswordVerifier": verifier, "Salt": salt},
    )
    assert confirmed["UserConfirmationNecessary"] is False, (
        f"a pool that remembers every device asked for user confirmation: {confirmed!r}"
    )

    device = idp.admin_get_device(UserPoolId=pool_id, Username=username,
                                  DeviceKey=device_key)["Device"]
    assert device["DeviceKey"] == device_key, "AdminGetDevice returned a different device key"
    names = {a["Name"]: a["Value"] for a in device["DeviceAttributes"]}
    assert names.get("device_name") == "laptop", (
        f"the confirmed device carries attributes {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
