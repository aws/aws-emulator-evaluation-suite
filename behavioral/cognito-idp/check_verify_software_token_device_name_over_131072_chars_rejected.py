"""verify-software-token-device-name-over-131072-chars-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-device-name-over-131072-chars-rejected"
GROUP = "totp-device-name-length-bound"
SERVICES = ["cognito-idp"]

_USER = "paulo.santos"
_PASSWORD = "Authenticator-Pass7"
_STEP_S = 30


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_gone(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the listed not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _totp(secret_b32: str, at: float) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1, 30 s step) for the base32 secret at time ``at``."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", int(at // _STEP_S)), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifySoftwareToken refuses a 131073-character FriendlyDeviceName and leaves TOTP
    unverified, while the same code with a 131072-character name verifies the authenticator.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totpname-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _ignore_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="authenticator-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _ignore_gone(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    idp.admin_create_user(UserPoolId=pool_id, Username=_USER, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _ignore_gone(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=_USER),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=_USER, Password=_PASSWORD, Permanent=True
    )
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _USER, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]

    got = _refusal(
        lambda: idp.verify_software_token(
            AccessToken=token, UserCode=_totp(secret, time.time()), FriendlyDeviceName="d" * 131073
        )
    )
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{'d' * 131073}' at 'friendlyDeviceName' failed to "
        "satisfy constraint: Member must have length less than or equal to 131072",
    ), (
        f"a 131073-character FriendlyDeviceName answered {got[0]!r} with a "
        f"{len(got[1] or '')}-character message ending {(got[1] or '')[-160:]!r}"
    )
    got = _refusal(
        lambda: idp.admin_set_user_mfa_preference(
            UserPoolId=pool_id,
            Username=_USER,
            SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
        )
    )
    assert got == ("InvalidParameterException", "User has not verified software token mfa"), (
        f"after the refused verification, enabling TOTP for the user answered {got!r}"
    )

    # A code can straddle a 30 s step boundary; one retry with the next step's code covers it.
    for attempt in range(2):
        try:
            verified = idp.verify_software_token(
                AccessToken=token,
                UserCode=_totp(secret, time.time()),
                FriendlyDeviceName="d" * 131072,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CodeMismatchException" or attempt:
                raise
            time.sleep(_STEP_S - time.time() % _STEP_S + 1)
    assert verified.get("Status") == "SUCCESS", (
        f"a 131072-character FriendlyDeviceName verified with status {verified.get('Status')!r}"
    )
    idp.admin_set_user_mfa_preference(
        UserPoolId=pool_id,
        Username=_USER,
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )
    user = idp.admin_get_user(UserPoolId=pool_id, Username=_USER)
    assert user.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"the verified user's MFA settings read {user.get('UserMFASettingList')!r}"
    )
    assert user.get("PreferredMfaSetting") == "SOFTWARE_TOKEN_MFA", (
        f"the verified user's preferred MFA reads {user.get('PreferredMfaSetting')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
