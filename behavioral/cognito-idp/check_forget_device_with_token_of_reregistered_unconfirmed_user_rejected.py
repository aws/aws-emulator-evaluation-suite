"""forget-device-with-token-of-reregistered-unconfirmed-user-rejected."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forget-device-with-token-of-reregistered-unconfirmed-user-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_SECRET = "Wd8-copper-Meadow-51!"
_LOGIN = "holly.anders"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused, it answered {answer!r}")


def _unsigned_b64(seed: str, size: int) -> str:
    """Deterministic base64 bytes whose leading bit is clear, so they read as a positive integer."""
    raw = b""
    counter = 0
    while len(raw) < size:
        raw += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    raw = bytes([raw[0] & 0x7F]) + raw[1:size]
    return base64.b64encode(raw).decode("ascii")


def _sign_in_and_remember(idp, client_id: str, label: str):
    """Sign in, confirm the device the answer names, and return (access token, device key)."""
    result = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _LOGIN, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    device = result.get("NewDeviceMetadata")
    assert device and device.get("DeviceKey"), (
        f"a pool that tracks devices issued no NewDeviceMetadata: {sorted(result)!r}"
    )
    confirmed = idp.confirm_device(
        AccessToken=result["AccessToken"],
        DeviceKey=device["DeviceKey"],
        DeviceName=label,
        DeviceSecretVerifierConfig={
            "PasswordVerifier": _unsigned_b64(label + "-verifier", 256),
            "Salt": _unsigned_b64(label + "-salt", 16),
        },
    )
    assert confirmed.get("UserConfirmationNecessary") is False, (
        f"an always-remembered device still asks for user confirmation: {confirmed!r}"
    )
    return result["AccessToken"], device["DeviceKey"]


def _device_keys(idp, pool_id: str) -> set:
    keys, token = set(), None
    while True:
        page = idp.admin_list_devices(
            UserPoolId=pool_id, Username=_LOGIN, Limit=60, **({"PaginationToken": token} if token else {})
        )
        keys |= {d["DeviceKey"] for d in page.get("Devices", [])}
        token = page.get("PaginationToken")
        if not token:
            return keys


def _keys_until(idp, pool_id: str, predicate, what: str) -> set:
    """Poll the administrator device listing until ``predicate`` holds; raise after the deadline."""
    deadline = time.monotonic() + 30
    while True:
        keys = _device_keys(idp, pool_id)
        if predicate(keys):
            return keys
        if time.monotonic() > deadline:
            raise AssertionError(f"the device listing never showed {what}: {sorted(keys)!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An access token minted before its username was deleted and signed up again cannot forget a
    device: while the new user is unconfirmed, ForgetDevice answers UserNotConfirmedException.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-forgetdev-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="device-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    idp.sign_up(ClientId=client_id, Username=_LOGIN, Password=_SECRET)
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=_LOGIN),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=_LOGIN)
    stale_token, stale_device = _sign_in_and_remember(idp, client_id, "laptop-one")
    _keys_until(idp, pool_id, lambda k: stale_device in k, "the first confirmed device")

    idp.admin_delete_user(UserPoolId=pool_id, Username=_LOGIN)
    idp.sign_up(ClientId=client_id, Username=_LOGIN, Password=_SECRET)

    got = _refused(lambda: idp.forget_device(AccessToken=stale_token, DeviceKey=stale_device))
    want = ("UserNotConfirmedException", "User is not confirmed.")
    assert got == want, f"ForgetDevice with the pre-delete token answered {got!r}, expected {want!r}"
    status = idp.admin_get_user(UserPoolId=pool_id, Username=_LOGIN)["UserStatus"]
    assert status == "UNCONFIRMED", f"the refused ForgetDevice left the new user {status!r}"
    leftover = _device_keys(idp, pool_id)
    assert leftover == set(), f"the re-registered user inherited devices {sorted(leftover)!r}"

    # restore: once confirmed, the user's own fresh token forgets a device it remembered
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=_LOGIN)
    fresh_token, fresh_device = _sign_in_and_remember(idp, client_id, "laptop-two")
    _keys_until(idp, pool_id, lambda k: fresh_device in k, "the second confirmed device")
    idp.forget_device(AccessToken=fresh_token, DeviceKey=fresh_device)
    remaining = _keys_until(idp, pool_id, lambda k: fresh_device not in k, "the forgotten device gone")
    assert remaining == set(), f"after ForgetDevice the user still lists {sorted(remaining)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
