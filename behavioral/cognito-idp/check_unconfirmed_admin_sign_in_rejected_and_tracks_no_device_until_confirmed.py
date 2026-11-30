"""unconfirmed-admin-sign-in-rejected-and-tracks-no-device-until-confirmed."""
from __future__ import annotations

import base64
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unconfirmed-admin-sign-in-rejected-and-tracks-no-device-until-confirmed"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_SECRET = "Granite-Willow-93!pq"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


def _gone(undo, *missing: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _positive_b64(n_bytes: int) -> str:
    """Base64 of a positive big-endian integer, as ConfirmDevice reads its verifier and salt."""
    value = secrets.randbits(n_bytes * 8 - 1) | 1
    return base64.b64encode(value.to_bytes(n_bytes, "big")).decode("ascii")


def _settle(ctx, read, want: list, what: str, *, floor_s: float = 5.0) -> list:
    """Read until it returns ``want``; raise, naming ``what`` and the last count, when the wait runs out."""
    left = ctx.time_left()
    budget = 60.0 if left is None else min(60.0, left - 30.0)
    deadline = time.monotonic() + max(floor_s, budget)
    while True:
        value = read()
        if value == want:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still shows {len(value)} device(s), expected {len(want)}")
        time.sleep(1.0)


def _admin_keys(idp, pool_id: str, user: str) -> list[str]:
    return [d["DeviceKey"] for d in idp.admin_list_devices(UserPoolId=pool_id, Username=user)["Devices"]]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A self-registered user's admin password sign-in is refused with UserNotConfirmedException until
    the user is confirmed and leaves no device behind; once confirmed, the same sign-in mints a device
    that the user's own ListDevices shows."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-unconf-pool-"),
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-unconf-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _gone(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    user = ctx.unique_name("sim2real-unconf-user-")
    signed_up = idp.sign_up(ClientId=client_id, Username=user, Password=_SECRET)
    ctx.on_cleanup(
        _gone(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user), "UserNotFoundException")
    )
    assert signed_up["UserConfirmed"] is False, f"SignUp reported UserConfirmed={signed_up['UserConfirmed']!r}"

    def sign_in():
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
        )

    got = _refusal(sign_in)
    assert got == ("UserNotConfirmedException", "User is not confirmed."), (
        f"admin sign-in of an unconfirmed user answered {got!r}"
    )

    # The refused sign-in confirmed nobody and tracked no device.
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "UNCONFIRMED", f"the refused sign-in left the user {status!r}"
    keys = _admin_keys(idp, pool_id, user)
    assert keys == [], f"the refused sign-in left {len(keys)} tracked device(s)"

    # Restore: confirm the user; the identical sign-in now succeeds and mints a device.
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=user)
    result = sign_in()["AuthenticationResult"]
    device_key = (result.get("NewDeviceMetadata") or {}).get("DeviceKey")
    assert device_key, f"the confirmed sign-in returned no NewDeviceMetadata: {sorted(result)!r}"
    token = result["AccessToken"]
    idp.confirm_device(
        AccessToken=token,
        DeviceKey=device_key,
        DeviceName="hallway-laptop",
        DeviceSecretVerifierConfig={"PasswordVerifier": _positive_b64(256), "Salt": _positive_b64(16)},
    )

    own = _settle(ctx, lambda: [d["DeviceKey"] for d in idp.list_devices(AccessToken=token)["Devices"]],
                  [device_key], "the user's own ListDevices")
    assert own == [device_key], f"the user's own ListDevices shows {len(own)} device(s), expected the one minted"
    admin_view = _settle(ctx, lambda: _admin_keys(idp, pool_id, user), [device_key], "AdminListDevices")
    assert admin_view == [device_key], f"AdminListDevices shows {len(admin_view)} device(s) after confirmation"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
