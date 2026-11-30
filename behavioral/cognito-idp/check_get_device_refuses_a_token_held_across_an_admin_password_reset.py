"""get-device-refuses-a-token-held-across-an-admin-password-reset."""
from __future__ import annotations

import base64
import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-device-refuses-a-token-held-across-an-admin-password-reset"
GROUP = "devices"
SERVICES = ["cognito-idp"]

_PASSWORD = "Kx7#mQ2vLp9!"
_RESET_MAILBOX = "success@simulator.amazonses.com"
# DeviceKeyType: a Region prefix, an underscore and a hex identifier, at most 55 characters.
_DEVICE_KEY = re.compile(r"[\w-]+_[0-9a-f-]{1,54}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _verifier(seed: str) -> dict:
    """A well-formed SRP verifier pair for ConfirmDevice; each decodes to a positive integer."""
    raw = b"\x2a" + hashlib.sha256(seed.encode()).digest()
    return {
        "PasswordVerifier": base64.b64encode(raw * 8).decode(),
        "Salt": base64.b64encode(raw[:16]).decode(),
    }


def _enrol(ctx, idp, pool_id, client_id, attrs) -> tuple[str, str, str]:
    """Create a confirmed user, sign it in once and remember the device it got: (user, token, key)."""
    user = ctx.unique_name("sim2real-devrst-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS", UserAttributes=attrs
    )
    ctx.on_cleanup(lambda u=user: _drop_user(idp, pool_id, u))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True
    )
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    meta = auth.get("NewDeviceMetadata")
    assert meta and meta.get("DeviceKey"), (
        f"a pool that tracks devices issued no NewDeviceMetadata at sign-in: {sorted(auth)!r}"
    )
    assert _DEVICE_KEY.fullmatch(meta["DeviceKey"]), (
        f"the device key issued at sign-in, {meta['DeviceKey']!r}, is not <region>_<hex id>"
    )
    token = auth["AccessToken"]
    idp.confirm_device(
        AccessToken=token,
        DeviceKey=meta["DeviceKey"],
        DeviceSecretVerifierConfig=_verifier(user),
        DeviceName="bench-laptop",
    )
    return user, token, meta["DeviceKey"]


def _drop_user(idp, pool_id, user) -> None:
    try:
        idp.admin_delete_user(UserPoolId=pool_id, Username=user)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("UserNotFoundException", "ResourceNotFoundException"):
            raise


def _drop_pool(idp, pool_id) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """After AdminResetUserPassword, GetDevice on the user's earlier access token is refused with
    PasswordResetRequiredException while the device itself survives, a peer's token still reads its
    device, and once a permanent password is set the user's fresh token reads the device again."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-devrst-pool-"),
        UserPoolTags={"sim2real": CHECK},
        AutoVerifiedAttributes=["email"],
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        DeviceConfiguration={
            "ChallengeRequiredOnNewDevice": False,
            "DeviceOnlyRememberedOnUserPrompt": False,
        },
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _drop_pool(idp, pool_id))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-devrst-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    reset_user, reset_token, reset_key = _enrol(
        ctx, idp, pool_id, client_id,
        [{"Name": "email", "Value": _RESET_MAILBOX}, {"Name": "email_verified", "Value": "true"}],
    )
    _peer, peer_token, peer_key = _enrol(ctx, idp, pool_id, client_id, [])

    before = idp.get_device(AccessToken=reset_token, DeviceKey=reset_key)["Device"]
    assert before["DeviceKey"] == reset_key, (
        f"GetDevice before the reset returned device key of length {len(before['DeviceKey'])}, "
        f"not the key ConfirmDevice remembered"
    )

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=reset_user)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=reset_user)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after AdminResetUserPassword the user is {status!r}"

    got = _refusal(lambda: idp.get_device(AccessToken=reset_token, DeviceKey=reset_key))
    assert got == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"GetDevice on a token held across the reset answered {got!r}"
    )

    # The refusal is about the caller, not the device: the admin view still has it remembered.
    admin_view = idp.admin_get_device(
        UserPoolId=pool_id, Username=reset_user, DeviceKey=reset_key
    )["Device"]
    assert admin_view["DeviceKey"] == reset_key, "AdminGetDevice no longer finds the reset user's device"
    names = {a["Name"]: a["Value"] for a in admin_view["DeviceAttributes"]}
    assert names.get("device_name") == "bench-laptop", (
        f"the reset user's device lost the name ConfirmDevice gave it: {names!r}"
    )

    peer = idp.get_device(AccessToken=peer_token, DeviceKey=peer_key)["Device"]
    assert peer["DeviceKey"] == peer_key, "a peer user's GetDevice stopped working after another's reset"

    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=reset_user, Password=_PASSWORD, Permanent=True
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=reset_user)["UserStatus"]
    assert status == "CONFIRMED", f"after a permanent password the user is {status!r}"
    fresh = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": reset_user, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]
    after = idp.get_device(AccessToken=fresh, DeviceKey=reset_key)["Device"]
    assert after["DeviceKey"] == reset_key, "the restored user's fresh token cannot read its device"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
