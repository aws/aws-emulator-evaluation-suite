"""forget-device-while-admin-password-reset-pending-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forget-device-while-admin-password-reset-pending-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_PENDING = "Password reset required for the user"
_GONE = "Device does not exist."


def _refused(call) -> tuple:
    """The (code, message) pair ``call`` is refused with; raises if it succeeds instead."""
    try:
        result = call()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _remember(idp, access_token: str, device_key: str, name: str) -> None:
    """ConfirmDevice with a fresh, positive salt and verifier so the device is remembered."""
    idp.confirm_device(
        AccessToken=access_token, DeviceKey=device_key, DeviceName=name,
        DeviceSecretVerifierConfig={
            "PasswordVerifier": base64.b64encode(b"\x5c" + secrets.token_bytes(383)).decode(),
            "Salt": base64.b64encode(b"\x07" + secrets.token_bytes(15)).decode(),
        },
    )


def _status_of(idp, pool_id: str, username: str, device_key: str) -> str:
    device = idp.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=device_key)["Device"]
    values = {a["Name"]: a["Value"] for a in device["DeviceAttributes"]}
    return values.get("dev:device_remembered_status")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ForgetDevice with an access token issued before an admin password reset is refused while the
    reset is pending and the device stays remembered; once a permanent password is set it forgets.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-device-tracking.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-forget-reset-"),
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="kiosk",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = "kiosk-attendant"
    secret = f"Fg{secrets.token_hex(9)}-8z"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        # The reset code goes to the SES mailbox simulator; a verified address enables recovery.
        UserAttributes=[{"Name": "email", "Value": "success@simulator.amazonses.com"},
                        {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=secret, Permanent=True)

    def sign_in() -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": secret},
        )["AuthenticationResult"]

    front, back = sign_in(), sign_in()
    front_key = front["NewDeviceMetadata"]["DeviceKey"]
    back_key = back["NewDeviceMetadata"]["DeviceKey"]
    _remember(idp, front["AccessToken"], front_key, "front-desk")
    _remember(idp, back["AccessToken"], back_key, "back-office")
    assert _status_of(idp, pool_id, username, back_key) == "remembered", "the back-office device is not remembered"

    idp.forget_device(AccessToken=front["AccessToken"], DeviceKey=front_key)
    control = _refused(lambda: idp.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=front_key))
    assert control == ("ResourceNotFoundException", _GONE), (
        f"a device forgotten before any reset still answers AdminGetDevice with {control!r}"
    )

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=username)
    pending = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert pending == "RESET_REQUIRED", f"the reset left the user {pending!r}, expected RESET_REQUIRED"

    got = _refused(lambda: idp.forget_device(AccessToken=back["AccessToken"], DeviceKey=back_key))
    assert got == ("PasswordResetRequiredException", _PENDING), (
        f"ForgetDevice during the pending reset answered {got!r}, "
        f"expected ('PasswordResetRequiredException', {_PENDING!r})"
    )
    kept = _status_of(idp, pool_id, username, back_key)
    assert kept == "remembered", f"the refused ForgetDevice changed the device to {kept!r}"

    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=secret, Permanent=True)
    idp.forget_device(AccessToken=back["AccessToken"], DeviceKey=back_key)
    gone = _refused(lambda: idp.admin_get_device(UserPoolId=pool_id, Username=username, DeviceKey=back_key))
    assert gone == ("ResourceNotFoundException", _GONE), (
        f"after the permitted ForgetDevice, AdminGetDevice answered {gone!r}"
    )
    again = _refused(lambda: idp.forget_device(AccessToken=back["AccessToken"], DeviceKey=back_key))
    assert again == ("ResourceNotFoundException", _GONE), f"forgetting the device twice answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
