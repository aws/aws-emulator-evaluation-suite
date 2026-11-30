"""list-devices-after-admin-password-reset-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-devices-after-admin-password-reset-rejected"
GROUP = "user-state"
SERVICES = ["cognito-idp"]

_FIRST = "Reset-Flow-4u!Zm"
_SECOND = "Reset-Flow-5v!Yn"
_RESET = ("PasswordResetRequiredException", "Password reset required for the user")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _device_keys(listing):
    return sorted(d["DeviceKey"] for d in listing.get("Devices", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """After AdminResetUserPassword, ListDevices with the user's earlier access token is refused with
    PasswordResetRequiredException while the remembered device survives; a new password restores it.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminResetUserPassword.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html
    """
    cip = ctx.client("cognito-idp")
    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-reset-devices-"),
        DeletionProtection="INACTIVE",
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": True,
        },
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: cip.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="devices-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "device-holder"
    cip.admin_create_user(
        UserPoolId=pool_id,
        Username=user,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": "success@simulator.amazonses.com"},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    cip.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_FIRST, Permanent=True)

    def sign_in(password):
        return cip.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )["AuthenticationResult"]

    auth = sign_in(_FIRST)
    token = auth["AccessToken"]
    device_key = auth["NewDeviceMetadata"]["DeviceKey"]
    # The salt and verifier are read as signed big-endian integers: a leading zero keeps them positive.
    salt = b"\x00" + hashlib.sha256(device_key.encode()).digest()[:16]
    verifier = b"\x00" + hashlib.sha256(salt + b"reset").digest()
    cip.confirm_device(
        AccessToken=token,
        DeviceKey=device_key,
        DeviceName="reset-test-device",
        DeviceSecretVerifierConfig={
            "PasswordVerifier": base64.b64encode(verifier).decode(),
            "Salt": base64.b64encode(salt).decode(),
        },
    )
    cip.update_device_status(
        AccessToken=token, DeviceKey=device_key, DeviceRememberedStatus="remembered"
    )

    listed = _device_keys(cip.list_devices(AccessToken=token))
    assert listed == [device_key], (
        f"ListDevices before the reset returned {len(listed)} device(s), expected the one remembered"
    )

    cip.admin_reset_user_password(UserPoolId=pool_id, Username=user)
    status = cip.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "RESET_REQUIRED", f"UserStatus after AdminResetUserPassword is {status!r}"

    refused = _refusal(lambda: cip.list_devices(AccessToken=token))
    assert refused == _RESET, f"ListDevices after the reset answered {refused!r}, expected {_RESET!r}"

    # The refusal is about the user's state: the device record itself is untouched.
    kept = _device_keys(cip.admin_list_devices(UserPoolId=pool_id, Username=user))
    assert kept == [device_key], (
        f"AdminListDevices after the reset returned {len(kept)} device(s), expected the remembered one"
    )

    cip.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=_SECOND, Permanent=True
    )
    fresh = sign_in(_SECOND)["AccessToken"]
    restored = _device_keys(cip.list_devices(AccessToken=fresh))
    assert restored == [device_key], (
        f"ListDevices after a new password returned {len(restored)} device(s), expected the remembered one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
