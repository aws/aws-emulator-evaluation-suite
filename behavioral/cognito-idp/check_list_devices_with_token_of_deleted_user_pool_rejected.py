"""list-devices-with-token-of-deleted-user-pool-rejected."""
from __future__ import annotations

import base64
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-devices-with-token-of-deleted-user-pool-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _gone_ok(undo, *absent):
    """Cleanup that runs ``undo``; only the listed not-found codes mean it was already gone."""

    def cleanup():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return cleanup


def _verifier():
    """A device password verifier and salt: random bytes whose leading bit is clear."""
    def blob(n):
        raw = bytearray(secrets.token_bytes(n))
        raw[0] &= 0x7F
        return base64.b64encode(bytes(raw)).decode()

    return {"PasswordVerifier": blob(256), "Salt": blob(16)}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListDevices with an access token whose user pool has been deleted is refused with
    ResourceNotFoundException naming the pool, while the same token listed the user's
    remembered device as long as the pool existed.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-devpool-"),
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="tablet-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "device-owner"
    password = "Lp7%" + secrets.token_hex(10)
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    token = auth["AccessToken"]
    device_key = auth["NewDeviceMetadata"]["DeviceKey"]
    assert device_key.startswith(f"{ctx.region}_"), (
        f"the issued device key ({len(device_key)} chars) does not start with the Region"
    )
    idp.confirm_device(AccessToken=token, DeviceKey=device_key,
                       DeviceSecretVerifierConfig=_verifier(), DeviceName="kitchen-tablet")

    listed = idp.list_devices(AccessToken=token)["Devices"]
    assert [d["DeviceKey"] for d in listed] == [device_key], (
        f"while the pool existed ListDevices returned {len(listed)} device(s), "
        "not exactly the one confirmed"
    )

    idp.delete_user_pool(UserPoolId=pool_id)
    gone = _refusal(lambda: idp.describe_user_pool(UserPoolId=pool_id))
    assert gone == ("ResourceNotFoundException", f"User pool {pool_id} does not exist."), (
        f"the deleted pool still reads as {gone!r}"
    )

    got = _refusal(lambda: idp.list_devices(AccessToken=token))
    assert got == ("ResourceNotFoundException", f"User pool {pool_id} does not exist."), (
        f"ListDevices with the deleted pool's token answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
