"""list-devices-refuses-access-token-until-pool-tracks-devices."""
from __future__ import annotations

import base64
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-devices-refuses-access-token-until-pool-tracks-devices"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_UNTRACKED = ("InvalidUserPoolConfigurationException", "Device tracking not currently enabled for this pool.")


def _refusal(fn):
    """The (code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s):
    """A poll's bound: cap_s, kept inside the runner's remaining time with a floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _positive_b64(n):
    """n random bytes, base64, whose leading bit is clear: AWS reads them as a signed integer."""
    raw = bytearray(secrets.token_bytes(n))
    raw[0] = (raw[0] & 0x7F) | 0x01
    return base64.b64encode(bytes(raw)).decode()


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListDevices with a user's own access token is refused while the pool tracks no devices;
    once tracking is on, the same token lists nothing until a sign-in's device is confirmed,
    and then lists exactly that device.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devlist-pool-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-devlist-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-devlist-user-")
    password = f"Aa1!{secrets.token_urlsafe(18)}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    def sign_in():
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]

    first = sign_in()
    token = first["AccessToken"]
    assert "NewDeviceMetadata" not in first, f"an untracked pool handed out device metadata: {sorted(first)!r}"
    # Legal neighbour: the same token is good for GetUser, so the refusal is about device tracking.
    me = idp.get_user(AccessToken=token)["Username"]
    assert me == username, f"GetUser with the token named {me!r}, not the user"
    refused = _refusal(lambda: idp.list_devices(AccessToken=token, Limit=10))
    assert refused == _UNTRACKED, f"ListDevices on a pool without device tracking gave {refused!r}"

    idp.update_user_pool(
        UserPoolId=pool_id,
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": False},
    )

    # The configuration change applies asynchronously; wait for the refusal to lift, then read.
    deadline = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        try:
            listed = idp.list_devices(AccessToken=token, Limit=10)
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            if got != _UNTRACKED or time.monotonic() > deadline:
                raise
        time.sleep(2)
    assert listed["Devices"] == [], f"a user who confirmed no device lists {listed['Devices']!r}"

    second = sign_in()
    device = second.get("NewDeviceMetadata")
    assert device, f"a sign-in on a tracking pool carried no device: {sorted(second)!r}"
    device_key = device.get("DeviceKey") or ""
    key_shape = rf"{re.escape(ctx.region)}_[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}"
    assert re.fullmatch(key_shape, device_key), (
        f"DeviceKey should read <region>_<uuid> ({key_shape}), got {device_key!r}"
    )
    idp.confirm_device(
        AccessToken=second["AccessToken"], DeviceKey=device_key, DeviceName="sim2real-bench-laptop",
        DeviceSecretVerifierConfig={
            "PasswordVerifier": _positive_b64(64),
            "Salt": _positive_b64(16),
        },
    )
    # A confirmed device may reach the listing late; read until it appears, within a bound.
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        keys = [d["DeviceKey"] for d in idp.list_devices(AccessToken=token, Limit=10)["Devices"]]
        if device_key in keys:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the confirmed device never appeared in the listing; last read {keys!r}")
        time.sleep(2)
    assert keys == [device_key], f"after confirming one device the earlier token lists {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
