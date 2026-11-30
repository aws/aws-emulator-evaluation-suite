"""associate-software-token-rejected-until-pool-enables-totp."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-software-token-rejected-until-pool-enables-totp"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_POOL_OFF = ("SoftwareTokenMFANotFoundException", "Software Token MFA has not been enabled by the userPool.")
_NO_SECRET = ("SoftwareTokenMFANotFoundException", "Software Token MFA does not exist for the user.")
_WRONG_CODE = ("EnableSoftwareTokenMFAException", "Code mismatch")


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _guarded(undo, *gone_codes):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _totp(secret_b32: str, at: float) -> str:
    """RFC 6238 six-digit code for a base32 secret at time ``at``."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _seconds_to_next_step() -> float:
    return 30.0 - (time.time() % 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A signed-in user cannot start TOTP setup while the pool has software-token MFA off, and
    the refusal leaves no secret behind; once the pool enables it, the same call yields a secret
    whose locally computed code verifies."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-gate-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-totp-gate-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _guarded(
            lambda c=client_id: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c),
            "ResourceNotFoundException",
        )
    )

    username = "totp-gate-member"
    password = "Tg-" + secrets.token_hex(8) + "a7!Q"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _guarded(
            lambda u=username: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    token = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]

    # Positive control: the access token is accepted for a self-service read.
    me = idp.get_user(AccessToken=token)
    assert me["Username"] == username, f"GetUser with the fresh token named {me['Username']!r}"

    mfa = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert mfa["MfaConfiguration"] == "OFF", f"a new pool reported MfaConfiguration {mfa['MfaConfiguration']!r}"

    got = _refusal(lambda: idp.associate_software_token(AccessToken=token))
    assert got == _POOL_OFF, f"AssociateSoftwareToken on a pool with TOTP off answered {got!r}, expected {_POOL_OFF!r}"

    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    mfa = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert mfa.get("SoftwareTokenMfaConfiguration") == {"Enabled": True}, (
        f"after enabling TOTP the pool reported {mfa.get('SoftwareTokenMfaConfiguration')!r}"
    )

    # The refused association stored nothing: there is no secret to verify against.
    got = _refusal(lambda: idp.verify_software_token(AccessToken=token, UserCode="000000"))
    assert got == _NO_SECRET, f"verifying before any accepted association answered {got!r}, expected {_NO_SECRET!r}"

    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]
    assert len(secret) >= 16 and secret.isalnum(), f"SecretCode has an unexpected shape (length {len(secret)})"

    # A code outside every nearby TOTP step is refused against the stored secret.
    now = time.time()
    nearby = {_totp(secret, now + 30 * step) for step in range(-2, 3)}
    wrong = next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in nearby)
    got = _refusal(lambda: idp.verify_software_token(AccessToken=token, UserCode=wrong))
    assert got == _WRONG_CODE, f"verifying a code no nearby TOTP step yields answered {got!r}, expected {_WRONG_CODE!r}"

    status = None
    for _ in range(2):
        if _seconds_to_next_step() < 3:
            time.sleep(_seconds_to_next_step() + 0.5)  # fixed-wait: start inside one 30 s TOTP step
        try:
            status = idp.verify_software_token(
                AccessToken=token, UserCode=_totp(secret, time.time()), FriendlyDeviceName="gate-device"
            )["Status"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("EnableSoftwareTokenMFAException", "CodeMismatchException"):
                raise
            time.sleep(_seconds_to_next_step() + 0.5)  # fixed-wait: the next TOTP step brings a fresh code
    assert status == "SUCCESS", f"VerifySoftwareToken with a locally computed code returned {status!r}"

    # Only a verified token can be made the user's MFA method.
    idp.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=username, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True}
    )
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    assert (user.get("UserMFASettingList"), user.get("PreferredMfaSetting")) == (["SOFTWARE_TOKEN_MFA"], "SOFTWARE_TOKEN_MFA"), (
        f"after verifying, the user lists {user.get('UserMFASettingList')!r} preferring {user.get('PreferredMfaSetting')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
