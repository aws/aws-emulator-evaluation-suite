"""admin-mfa-preference-applies-while-password-reset-required."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-mfa-preference-applies-while-password-reset-required"
GROUP = "mfa-preference"
SERVICES = ["cognito-idp"]

_PASSWORD = "Totp-Enrolled-4k"
_MAILBOX = "success@simulator.amazonses.com"
# identifier patterns the API model declares; a TOTP secret is RFC 4648 base32 without padding
_POOL_ID = re.compile(r"[\w-]{1,54}_[0-9a-zA-Z]+")
_CLIENT_ID = re.compile(r"[\w+]{1,128}")
_TOTP_SECRET = re.compile(r"[A-Z2-7]{16,}")
_ON = {"Enabled": True, "PreferredMfa": True}
_OFF = {"Enabled": False, "PreferredMfa": False}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(fn, *codes):
    """Cleanup wrapper: run ``fn``; only the listed not-found codes count as already gone."""

    def run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run


def _shaped(label: str, value, pattern: re.Pattern) -> str:
    """Return ``value`` once it is a string matching ``pattern``; only its length is reported."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"{label} is not well formed: {type(value).__name__} of length {len(str(value))}"
    )
    return value


def _totp(secret_b32: str, step: int) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1, 30 s steps) for time step ``step``."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _enrol_software_token(cip, access_token: str) -> None:
    """Associate a TOTP secret and verify it; a code rejected at a step boundary is retried once."""
    secret = _shaped("the software token secret",
                     cip.associate_software_token(AccessToken=access_token).get("SecretCode"),
                     _TOTP_SECRET)
    for attempt in range(2):
        step = int(time.time()) // 30
        try:
            answer = cip.verify_software_token(
                AccessToken=access_token, UserCode=_totp(secret, step),
                FriendlyDeviceName="sim2real-authenticator",
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "EnableSoftwareTokenMFAException" or attempt == 1:
                raise
            # a TOTP code is valid per 30 s step: wait for the next step before a fresh code
            while int(time.time()) // 30 == step:
                time.sleep(1)
            continue
        assert answer["Status"] == "SUCCESS", f"VerifySoftwareToken answered {answer!r}"
        return


def _user_state(cip, pool_id: str, username: str):
    user = cip.admin_get_user(UserPoolId=pool_id, Username=username)
    return (user["UserStatus"], user.get("PreferredMfaSetting"),
            sorted(user.get("UserMFASettingList", [])))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AdminSetUserMFAPreference still changes the MFA factors of a user in RESET_REQUIRED, whose
    password sign-in is refused, and the change leaves the user in RESET_REQUIRED.
    """
    cip = ctx.client("cognito-idp")

    pool = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfareset-"),
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    ctx.on_cleanup(_gone(lambda: cip.delete_user_pool(UserPoolId=pool["Id"]),
                         "ResourceNotFoundException"))
    pool_id = _shaped("the created user pool id", pool.get("Id"), _POOL_ID)
    cip.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )

    client = cip.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-mfareset-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id = _shaped("the created app client id", client.get("ClientId"), _CLIENT_ID)

    username = ctx.unique_name("sim2real-mfauser-")
    cip.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": _MAILBOX},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    cip.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    def sign_in():
        return cip.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
        )

    _enrol_software_token(cip, sign_in()["AuthenticationResult"]["AccessToken"])
    cip.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=username, SoftwareTokenMfaSettings=_ON,
    )
    state = _user_state(cip, pool_id, username)
    assert state == ("CONFIRMED", "SOFTWARE_TOKEN_MFA", ["SOFTWARE_TOKEN_MFA"]), (
        f"user state after preferring TOTP was {state!r}"
    )

    cip.admin_reset_user_password(UserPoolId=pool_id, Username=username)
    # the reset is in force: the user's own password sign-in is refused
    got = _refusal(sign_in)
    assert got == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"password sign-in for a RESET_REQUIRED user answered {got!r}"
    )

    cip.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=username, SoftwareTokenMfaSettings=_OFF,
    )
    state = _user_state(cip, pool_id, username)
    assert state == ("RESET_REQUIRED", None, []), (
        f"user state after disabling TOTP during a reset was {state!r}"
    )

    cip.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=username, SoftwareTokenMfaSettings=_ON,
    )
    state = _user_state(cip, pool_id, username)
    assert state == ("RESET_REQUIRED", "SOFTWARE_TOKEN_MFA", ["SOFTWARE_TOKEN_MFA"]), (
        f"user state after re-preferring TOTP during a reset was {state!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
