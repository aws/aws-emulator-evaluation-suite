"""verify-software-token-seven-digit-code-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-seven-digit-code-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

_PASSWORD = "Kd5&rTq9Wm3!"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused but it succeeded")


def _one_time_code(secret: str) -> str:
    """The RFC 6238 six-digit code (SHA-1, 30 s step) for the base32 ``secret`` at this instant."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifySoftwareToken refuses a seven-digit code at validation and leaves the token unverified,
    so the TOTP preference cannot be set; the six-digit code then verifies and the preference sticks.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totplen-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="authenticator-enrolment",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "paulo.santos"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)
    access_token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]

    secret = idp.associate_software_token(AccessToken=access_token)["SecretCode"]

    seven = _one_time_code(secret) + "4"
    code, message = _refusal(
        lambda: idp.verify_software_token(AccessToken=access_token, UserCode=seven)
    )
    expected = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'userCode' failed to satisfy constraint: "
        "Member must have length less than or equal to 6",
    )
    assert (code, message) == expected, f"a seven-digit code gave {(code, message)!r}"

    def prefer_totp() -> None:
        idp.set_user_mfa_preference(
            AccessToken=access_token,
            SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
        )

    code, message = _refusal(prefer_totp)
    assert (code, message) == ("InvalidParameterException", "User has not verified software token mfa"), (
        f"preferring TOTP after the refused verification gave {(code, message)!r}"
    )

    verified = idp.verify_software_token(AccessToken=access_token, UserCode=_one_time_code(secret))
    assert verified["Status"] == "SUCCESS", f"the six-digit code verified with status {verified['Status']!r}"
    prefer_totp()
    stored = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    assert stored.get("PreferredMfaSetting") == "SOFTWARE_TOKEN_MFA", (
        f"the user's preferred MFA reads {stored.get('PreferredMfaSetting')!r}, expected SOFTWARE_TOKEN_MFA"
    )
    assert stored.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"the user's MFA list reads {stored.get('UserMFASettingList')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
