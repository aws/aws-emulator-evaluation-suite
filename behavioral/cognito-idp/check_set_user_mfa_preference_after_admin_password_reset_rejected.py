"""set-user-mfa-preference-after-admin-password-reset-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-mfa-preference-after-admin-password-reset-rejected"
GROUP = "state-machine"
SERVICES = ["cognito-idp"]

_FIRST_PASSWORD = "Hv4$kPw9!rTz2mQ"
_SECOND_PASSWORD = "Jd8%nLx3@sYe6bW"
_RESET_PENDING = "Password reset required for the user"
_TOTP_OFF = {"Enabled": False, "PreferredMfa": False}


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {out!r}")


def _gone(fn, *codes):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return undo


def _totp(secret_b32: str, at: float) -> str:
    """RFC 6238 six-digit code for a base32 secret at Unix time ``at`` (30 s step, SHA-1)."""
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _enrol_totp(idp, token):
    """Associate an authenticator and verify it, retrying once in the next 30 s step."""
    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]
    for attempt in range(2):
        try:
            return idp.verify_software_token(
                AccessToken=token, UserCode=_totp(secret, time.time()), FriendlyDeviceName="phone"
            )["Status"]
        except ClientError as exc:
            if attempt or exc.response["Error"]["Code"] not in ("CodeMismatchException", "EnableSoftwareTokenMFAException"):
                raise
            time.sleep(30 - time.time() % 30 + 1)  # fixed-wait: the next TOTP time step
    raise AssertionError("unreachable")


def _mfa_view(idp, pool_id, username):
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return user["UserStatus"], user.get("PreferredMfaSetting"), sorted(user.get("UserMFASettingList") or [])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once an administrator resets a user's password, SetUserMFAPreference with that user's
    access token is refused and the MFA preference is unchanged, until a new password is set.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminResetUserPassword.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfarst-pool-"),
        UserPoolTier="LITE",
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="console-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("operator-")
    # The reset code goes to the mailbox simulator, the only address the user has.
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": "success@simulator.amazonses.com"},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_FIRST_PASSWORD, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _FIRST_PASSWORD},
    )["AuthenticationResult"]["AccessToken"]

    verified = _enrol_totp(idp, token)
    assert verified == "SUCCESS", f"VerifySoftwareToken returned status {verified!r}"
    idp.set_user_mfa_preference(AccessToken=token, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True})
    enrolled = _mfa_view(idp, pool_id, username)
    assert enrolled == ("CONFIRMED", "SOFTWARE_TOKEN_MFA", ["SOFTWARE_TOKEN_MFA"]), (
        f"after preferring TOTP the user reads as {enrolled!r}"
    )

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=username)
    refused = _refusal(lambda: idp.set_user_mfa_preference(AccessToken=token, SoftwareTokenMfaSettings=_TOTP_OFF))
    assert refused == ("PasswordResetRequiredException", _RESET_PENDING), (
        f"SetUserMFAPreference after the admin reset answered {refused!r}, "
        f"expected ('PasswordResetRequiredException', {_RESET_PENDING!r})"
    )
    held = _mfa_view(idp, pool_id, username)
    assert held == ("RESET_REQUIRED", "SOFTWARE_TOKEN_MFA", ["SOFTWARE_TOKEN_MFA"]), (
        f"after the refused change the user reads as {held!r}; the TOTP preference must be intact"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECOND_PASSWORD, Permanent=True)
    idp.set_user_mfa_preference(AccessToken=token, SoftwareTokenMfaSettings=_TOTP_OFF)
    cleared = _mfa_view(idp, pool_id, username)
    assert cleared == ("CONFIRMED", None, []), (
        f"after a new password the same request should clear the preference; the user reads as {cleared!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
