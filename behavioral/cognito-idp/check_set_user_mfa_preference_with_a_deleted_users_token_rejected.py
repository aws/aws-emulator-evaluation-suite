"""set-user-mfa-preference-with-a-deleted-users-token-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-mfa-preference-with-a-deleted-users-token-rejected"
GROUP = "mfa-preference"
SERVICES = ["cognito-idp"]

_PASSWORD = "Rv8#tallow-Quince"
_PREFER_TOTP = {"Enabled": True, "PreferredMfa": True}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that returns only on the resource's own not-found codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _totp(secret_b32: str, at: float) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1, 30 s step) for a base32 secret."""
    padded = secret_b32 + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded.upper())
    digest = hmac.new(key, struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _register_totp(idp, token: str) -> None:
    """Associate and verify a software token for the token's user, retrying once across a step."""
    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]
    for attempt in range(2):
        try:
            got = idp.verify_software_token(
                AccessToken=token, UserCode=_totp(secret, time.time()), FriendlyDeviceName="phone"
            )
        except ClientError as exc:
            if attempt or exc.response["Error"]["Code"] != "EnableSoftwareTokenMFAException":
                raise
            # a code minted at the end of a 30 s step can be checked in the next one
            time.sleep(31 - time.time() % 30)  # fixed-wait: waits out one TOTP step
            continue
        assert got["Status"] == "SUCCESS", f"VerifySoftwareToken status was {got['Status']!r}"
        return


def _sign_in(idp, pool_id: str, client_id: str, username: str) -> str:
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    assert "AuthenticationResult" in auth, f"sign-in returned a challenge: {auth.get('ChallengeName')!r}"
    return auth["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SetUserMFAPreference with the access token of a user deleted after sign-in is refused with
    UserNotFoundException, while a twin user's identical request sets TOTP as preferred MFA.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfapref-"),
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
        ClientName="mfapref-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    tokens = {}
    for username in ("staying-user", "leaving-user"):
        idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
        ctx.on_cleanup(
            _teardown(
                lambda u=username: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
                "UserNotFoundException",
            )
        )
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
        )
        tokens[username] = _sign_in(idp, pool_id, client_id, username)
        _register_totp(idp, tokens[username])

    idp.set_user_mfa_preference(
        AccessToken=tokens["staying-user"], SoftwareTokenMfaSettings=_PREFER_TOTP
    )
    staying = idp.admin_get_user(UserPoolId=pool_id, Username="staying-user")
    assert staying.get("PreferredMfaSetting") == "SOFTWARE_TOKEN_MFA", (
        f"the twin's preferred MFA is {staying.get('PreferredMfaSetting')!r}, "
        "expected 'SOFTWARE_TOKEN_MFA'"
    )
    assert staying.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"the twin's MFA list is {staying.get('UserMFASettingList')!r}"
    )

    idp.admin_delete_user(UserPoolId=pool_id, Username="leaving-user")
    got = _refusal(
        lambda: idp.set_user_mfa_preference(
            AccessToken=tokens["leaving-user"], SoftwareTokenMfaSettings=_PREFER_TOTP
        )
    )
    assert got == ("UserNotFoundException", "User does not exist."), (
        f"SetUserMFAPreference for a deleted user's token answered {got!r}"
    )

    gone = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username="leaving-user"))
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"AdminGetUser for the deleted user answered {gone!r}"
    )
    again = idp.admin_get_user(UserPoolId=pool_id, Username="staying-user")
    assert again.get("PreferredMfaSetting") == "SOFTWARE_TOKEN_MFA", (
        f"after the refusal the twin's preferred MFA is {again.get('PreferredMfaSetting')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
