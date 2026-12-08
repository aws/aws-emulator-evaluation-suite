"""token-device-calls-outside-the-pool-region-rejected."""
from __future__ import annotations

import base64
import os
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "token-device-calls-outside-the-pool-region-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]


def _refusal(fn, pool_id):
    """((code, message with the pool id masked), HTTP status) of the ClientError ``fn`` raises."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        message = (err.get("Message") or "").replace(pool_id, "<pool-id>")
        return (err["Code"], message), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, it succeeded with {got!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _verifier_part(size):
    """Base64 of random bytes read as a non-negative big-endian integer."""
    raw = bytearray(os.urandom(size))
    raw[0] &= 0x7F
    return base64.b64encode(bytes(raw)).decode()


def _listed_keys(idp, token):
    keys, page = [], None
    while True:
        kwargs = {"AccessToken": token, "Limit": 60}
        if page:
            kwargs["PaginationToken"] = page
        out = idp.list_devices(**kwargs)
        keys += [d["DeviceKey"] for d in out["Devices"]]
        page = out.get("PaginationToken")
        if not page:
            return keys


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user's device calls answer only in the pool's Region: sent to a Region where the pool does
    not exist, ListDevices, UpdateDeviceStatus and ForgetDevice are refused as an unknown pool,
    changing nothing.
    """
    idp = ctx.client("cognito-idp")
    # A second Region, where this pool does not exist.
    elsewhere = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    far = ctx.client("cognito-idp", region=elsewhere)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("devregion-"),
        UserPoolTier="ESSENTIALS",
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), f"pool id {pool_id!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="handset-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "jane.doe"
    secret = f"Qz7!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)
    result = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]
    token = result["AccessToken"]
    device_key = result["NewDeviceMetadata"]["DeviceKey"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-f-]{{36}}", device_key), (
        f"device key {device_key!r} is not <region>_<uuid>"
    )

    confirmed = idp.confirm_device(
        AccessToken=token,
        DeviceKey=device_key,
        DeviceName="kitchen-tablet",
        DeviceSecretVerifierConfig={"PasswordVerifier": _verifier_part(64), "Salt": _verifier_part(16)},
    )
    assert confirmed["UserConfirmationNecessary"] is False, (
        f"a pool that always remembers devices asked for confirmation: {confirmed!r}"
    )
    assert _listed_keys(idp, token) == [device_key], "the remembered device is not listed at home"

    unknown_pool = ("ResourceNotFoundException", "User pool <pool-id> does not exist.")
    listed_far, listed_status = _refusal(lambda: far.list_devices(AccessToken=token), pool_id)
    assert listed_far == unknown_pool, f"ListDevices in {elsewhere} gave {listed_far!r}"
    assert listed_status == 400, f"ListDevices in {elsewhere} answered HTTP {listed_status}"
    updated_far, updated_status = _refusal(lambda: far.update_device_status(
        AccessToken=token, DeviceKey=device_key, DeviceRememberedStatus="not_remembered"), pool_id)
    assert updated_far == unknown_pool, f"UpdateDeviceStatus in {elsewhere} gave {updated_far!r}"
    assert updated_status == 400, f"UpdateDeviceStatus in {elsewhere} answered HTTP {updated_status}"
    forgot_far, forgot_status = _refusal(
        lambda: far.forget_device(AccessToken=token, DeviceKey=device_key), pool_id)
    assert forgot_far == unknown_pool, f"ForgetDevice in {elsewhere} gave {forgot_far!r}"
    assert forgot_status == 400, f"ForgetDevice in {elsewhere} answered HTTP {forgot_status}"

    still = _listed_keys(idp, token)
    assert still == [device_key], f"the refused calls changed the remembered devices to {still!r}"

    idp.update_device_status(
        AccessToken=token, DeviceKey=device_key, DeviceRememberedStatus="not_remembered")
    assert _listed_keys(idp, token) == [], "a not_remembered device is still listed at home"

    idp.forget_device(AccessToken=token, DeviceKey=device_key)
    gone, gone_status = _refusal(
        lambda: idp.get_device(AccessToken=token, DeviceKey=device_key), pool_id)
    assert gone == ("ResourceNotFoundException", "Device does not exist."), (
        f"GetDevice after a home ForgetDevice gave {gone!r}"
    )
    assert gone_status == 400, f"GetDevice after a home ForgetDevice answered HTTP {gone_status}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
