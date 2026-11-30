"""verify-software-token-for-a-deleted-user-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-for-a-deleted-user-rejected"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_PASSWORD = "Qz7!vRm2#Lp9wXk4"
_STEP_S = 30


def _totp(secret_b32: str, at: float) -> str:
    """The six-digit RFC 6238 code (HMAC-SHA1, 30 s step) for ``secret_b32`` at ``at``."""
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    digest = hmac.new(key, struct.pack(">Q", int(at // _STEP_S)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _fresh_code(secret_b32: str) -> str:
    """A code with at least 5 s of its step left, so it is still current when it arrives."""
    while _STEP_S - (time.time() % _STEP_S) < 5:
        time.sleep(1)  # fixed-wait: lets a 30 s TOTP step roll over
    return _totp(secret_b32, time.time())


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _signed_in_user(idp, pool_id: str, client_id: str, username: str, ctx) -> str:
    """Create a confirmed user with a permanent password and return its access token."""
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                            "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    return auth["AuthenticationResult"]["AccessToken"]


def _gone_ok(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only when the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A correct TOTP code from a user deleted after associating a software token is refused as
    user-not-found, while the same flow for a live user verifies.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-totpdel-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="totp-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    live_name = ctx.unique_name("sim2real-live-")
    gone_name = ctx.unique_name("sim2real-gone-")
    live_token = _signed_in_user(idp, pool_id, client_id, live_name, ctx)
    gone_token = _signed_in_user(idp, pool_id, client_id, gone_name, ctx)

    live_secret = idp.associate_software_token(AccessToken=live_token)["SecretCode"]
    gone_secret = idp.associate_software_token(AccessToken=gone_token)["SecretCode"]

    verified = idp.verify_software_token(AccessToken=live_token, UserCode=_fresh_code(live_secret))
    assert verified["Status"] == "SUCCESS", (
        f"a correct code for the live user gave status {verified.get('Status')!r}, expected 'SUCCESS'"
    )

    idp.admin_delete_user(UserPoolId=pool_id, Username=gone_name)
    gone_read = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=gone_name))
    assert gone_read == ("UserNotFoundException", "User does not exist."), (
        f"reading the deleted user gave {gone_read!r}"
    )

    got = _refusal(lambda: idp.verify_software_token(
        AccessToken=gone_token, UserCode=_fresh_code(gone_secret)))
    assert got == ("UserNotFoundException", "User does not exist."), (
        f"verifying a correct code for the deleted user gave {got!r}, "
        "expected ('UserNotFoundException', 'User does not exist.')"
    )

    idp.set_user_mfa_preference(
        AccessToken=live_token, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True})
    live_user = idp.admin_get_user(UserPoolId=pool_id, Username=live_name)
    assert live_user.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"the live user's MFA list after verifying is {live_user.get('UserMFASettingList')!r}, "
        "expected ['SOFTWARE_TOKEN_MFA']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
