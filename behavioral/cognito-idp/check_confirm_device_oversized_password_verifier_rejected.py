"""confirm-device-oversized-password-verifier-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-device-oversized-password-verifier-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_VERIFIER_LIMIT = 131072
_POOL_GONE = ("ResourceNotFoundException",)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _listed_device_keys(idp, pool_id: str, username: str) -> set:
    keys, token = set(), None
    while True:
        extra = {"PaginationToken": token} if token else {}
        page = idp.admin_list_devices(UserPoolId=pool_id, Username=username, Limit=60, **extra)
        keys.update(d["DeviceKey"] for d in page["Devices"])
        token = page.get("PaginationToken")
        if not token:
            return keys


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A device password verifier one character past 131072 is refused and the device stays
    unremembered; a verifier at the limit confirms the device, which the user's list then holds.
    """
    idp = ctx.client("cognito-idp")
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-device-verifier-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": True,
        },
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), *_POOL_GONE))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-tracker",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id), *_POOL_GONE))

    username = "device-owner"
    password = "Device-Owner-4k!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", *_POOL_GONE))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    result = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    assert "NewDeviceMetadata" in result, (
        f"a device-tracking pool issued no NewDeviceMetadata; result keys {sorted(result)!r}"
    )
    device_key = result["NewDeviceMetadata"]["DeviceKey"]
    token = result["AccessToken"]

    oversized = "A" * (_VERIFIER_LIMIT + 1)
    code, message = _refusal(lambda: raw.confirm_device(
        AccessToken=token, DeviceKey=device_key, DeviceName="oversized-verifier",
        DeviceSecretVerifierConfig={"PasswordVerifier": oversized, "Salt": "c2FsdA=="}))
    expected = (
        f"1 validation error detected: Value '{oversized}' at "
        "'deviceSecretVerifierConfig.passwordVerifier' failed to satisfy constraint: Member must "
        f"have length less than or equal to {_VERIFIER_LIMIT}"
    )
    # The message may echo the whole verifier, so a mismatch is quoted by its length and ends.
    assert (code, message) == ("InvalidParameterException", expected), (
        f"a {_VERIFIER_LIMIT + 1}-character verifier was refused with {code!r}, a "
        f"{len(message)}-character message {message[:80]!r} ... {message[-200:]!r}"
    )
    listed = _listed_device_keys(idp, pool_id, username)
    assert device_key not in listed, "the refused confirmation left the device in the user's list"

    confirmed = raw.confirm_device(
        AccessToken=token, DeviceKey=device_key, DeviceName="at-limit-verifier",
        DeviceSecretVerifierConfig={"PasswordVerifier": "A" * _VERIFIER_LIMIT, "Salt": "c2FsdA=="})
    assert confirmed.get("UserConfirmationNecessary") is True, (
        "a pool that remembers devices only on user prompt answered UserConfirmationNecessary "
        f"{confirmed.get('UserConfirmationNecessary')!r}"
    )

    listed = _listed_device_keys(idp, pool_id, username)
    assert listed == {device_key}, f"the user lists {len(listed)} device(s) after confirmation, expected 1"
    device = idp.admin_get_device(
        UserPoolId=pool_id, Username=username, DeviceKey=device_key)["Device"]
    names = {a["Name"]: a["Value"] for a in device["DeviceAttributes"]}
    assert names.get("device_name") == "at-limit-verifier", (
        f"the confirmed device reads back device_name {names.get('device_name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
