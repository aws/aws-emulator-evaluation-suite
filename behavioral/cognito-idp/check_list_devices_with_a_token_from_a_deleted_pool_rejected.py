"""list-devices-with-a-token-from-a-deleted-pool-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-devices-with-a-token-from-a-deleted-pool-rejected"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_SECRET = "Meadow-Lantern5$r"


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _drop_pool(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _listed_keys(idp, token):
    keys, page = [], {}
    while True:
        out = idp.list_devices(AccessToken=token, Limit=10, **page)
        keys += [d["DeviceKey"] for d in out.get("Devices", [])]
        if not out.get("PaginationToken"):
            return keys
        page = {"PaginationToken": out["PaginationToken"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An access token whose user pool has been deleted no longer lists the user's devices:
    ListDevices answers ResourceNotFoundException naming the pool, where it listed them before.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devgone-"),
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False,
                             "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="field-tablet",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "meadow-ranger"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET, Permanent=True)

    auth = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    token = auth["AccessToken"]
    device_key = auth["NewDeviceMetadata"]["DeviceKey"]
    idp.confirm_device(
        AccessToken=token, DeviceKey=device_key, DeviceName="tablet-north",
        DeviceSecretVerifierConfig={
            "PasswordVerifier": base64.b64encode(b"verifier-bytes-for-tablet").decode(),
            "Salt": base64.b64encode(b"salt-for-tablet").decode(),
        },
    )
    listed = _listed_keys(idp, token)
    assert listed == [device_key], f"the live pool listed {len(listed)} device(s), expected the one confirmed"

    idp.delete_user_pool(UserPoolId=pool_id)
    expected = ("ResourceNotFoundException", f"User pool {pool_id} does not exist.")
    got = _refusal(lambda: idp.describe_user_pool(UserPoolId=pool_id))
    assert got == expected, f"DescribeUserPool on the deleted pool gave {got!r}"

    got = _refusal(lambda: idp.list_devices(AccessToken=token))
    assert got == expected, f"ListDevices with the deleted pool's token gave {got!r}"
    got = _refusal(lambda: idp.get_device(AccessToken=token, DeviceKey=device_key))
    assert got == expected, f"GetDevice with the deleted pool's token gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
