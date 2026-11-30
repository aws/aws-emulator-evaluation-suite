"""confirm-device-with-token-from-before-admin-password-reset-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-device-with-token-from-before-admin-password-reset-rejected"
GROUP = "device-tracking"
SERVICES = ["cognito-idp"]

_RESET_PENDING = "Password reset required for the user"
_NO_DEVICE = "Device does not exist."
# The SES mailbox simulator accepts the reset code; account recovery needs a verified address.
_MAILBOX = "success@simulator.amazonses.com"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _verifier() -> dict:
    """A device secret verifier: positive big-endian salt and verifier, base64 encoded."""
    return {
        "PasswordVerifier": base64.b64encode(b"\x2a" + secrets.token_bytes(383)).decode(),
        "Salt": base64.b64encode(b"\x11" + secrets.token_bytes(15)).decode(),
    }


def _device_name(idp, pool_id: str, user: str, key: str) -> str:
    attrs = idp.admin_get_device(UserPoolId=pool_id, Username=user, DeviceKey=key)["Device"]
    return {a["Name"]: a["Value"] for a in attrs["DeviceAttributes"]}.get("device_name")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """While an admin password reset is pending, ConfirmDevice with an access token issued before
    the reset is refused and remembers nothing; a permanent password lets the same call succeed.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminResetUserPassword.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devreset-"),
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="handset-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "handset-owner"
    password = f"Dv-{secrets.token_hex(10)}4Q"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX}, {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password, Permanent=True)

    sessions = [
        idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                          AuthParameters={"USERNAME": user, "PASSWORD": password})["AuthenticationResult"]
        for _ in range(2)
    ]
    tablet, phone = sessions
    tablet_key = tablet["NewDeviceMetadata"]["DeviceKey"]
    phone_key = phone["NewDeviceMetadata"]["DeviceKey"]
    assert tablet_key != phone_key, "two sign-ins were handed the same new device key"

    confirmed = idp.confirm_device(AccessToken=tablet["AccessToken"], DeviceKey=tablet_key,
                                   DeviceSecretVerifierConfig=_verifier(), DeviceName="tablet")
    assert confirmed["UserConfirmationNecessary"] is False, (
        f"with every device remembered, ConfirmDevice asked for confirmation: {confirmed!r}"
    )
    assert _device_name(idp, pool_id, user, tablet_key) == "tablet", "the confirmed tablet is not named"

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=user)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after AdminResetUserPassword the user is {status!r}"

    got = _refusal(lambda: idp.confirm_device(
        AccessToken=phone["AccessToken"], DeviceKey=phone_key,
        DeviceSecretVerifierConfig=_verifier(), DeviceName="phone"))
    assert got == ("PasswordResetRequiredException", _RESET_PENDING), (
        f"ConfirmDevice during a pending reset answered {got!r}, "
        f"expected ('PasswordResetRequiredException', {_RESET_PENDING!r})"
    )
    absent = _refusal(lambda: idp.admin_get_device(UserPoolId=pool_id, Username=user, DeviceKey=phone_key))
    assert absent == ("ResourceNotFoundException", _NO_DEVICE), (
        f"after the refused ConfirmDevice, AdminGetDevice for the phone answered {absent!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password, Permanent=True)
    restored = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert restored == "CONFIRMED", f"a permanent password left the user {restored!r}"
    again = idp.confirm_device(AccessToken=phone["AccessToken"], DeviceKey=phone_key,
                               DeviceSecretVerifierConfig=_verifier(), DeviceName="phone")
    assert again["UserConfirmationNecessary"] is False, f"the repeated ConfirmDevice answered {again!r}"
    assert _device_name(idp, pool_id, user, phone_key) == "phone", "the phone was not remembered"

    listed: set = set()
    token = None
    while True:
        page = idp.admin_list_devices(UserPoolId=pool_id, Username=user, Limit=60,
                                      **({"PaginationToken": token} if token else {}))
        listed |= {d["DeviceKey"] for d in page["Devices"]}
        token = page.get("PaginationToken")
        if not token:
            break
    assert listed == {tablet_key, phone_key}, (
        f"AdminListDevices holds {len(listed)} device(s); expected exactly the tablet and the phone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
