"""software-token-verified-while-pool-mfa-off-takes-effect-on-reenable."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "software-token-verified-while-pool-mfa-off-takes-effect-on-reenable"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_PASSWORD = "Gx7#mQ2!vLp9wRt"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _totp(secret: str, step_offset: int = 0) -> str:
    """RFC 6238 six-digit code for a base32 secret at the current 30 s step."""
    padded = secret.upper() + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded)
    counter = int(time.time() // 30) + step_offset
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    start = mac[-1] & 0x0F
    value = (struct.unpack(">I", mac[start:start + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def _verify_with_fresh_code(idp, token: str, secret: str) -> dict:
    """VerifySoftwareToken with the current code, retried once after the 30 s step rolls over."""
    try:
        return idp.verify_software_token(AccessToken=token, UserCode=_totp(secret))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EnableSoftwareTokenMFAException":
            raise
    step_now = int(time.time() // 30)
    while int(time.time() // 30) == step_now:
        time.sleep(1)
    return idp.verify_software_token(AccessToken=token, UserCode=_totp(secret))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A token associated before the pool turns MFA off still verifies while MFA is off, though a new
    association is refused, and it is the enrolled factor once the pool enables software MFA again.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-off-"),
        UserPoolTags={"sim2real": "software-token-pool-mfa-off"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-totp-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-totp-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    def sign_in() -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
        )

    token = sign_in()["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]
    assert len(secret) >= 16, f"AssociateSoftwareToken returned a secret of {len(secret)} chars"

    idp.set_user_pool_mfa_config(UserPoolId=pool_id, MfaConfiguration="OFF")
    mfa = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert mfa["MfaConfiguration"] == "OFF" and "SoftwareTokenMfaConfiguration" not in mfa, (
        f"pool MFA after turning it off: {mfa!r}"
    )

    verified = _verify_with_fresh_code(idp, token, secret)
    assert verified["Status"] == "SUCCESS", (
        f"verifying the earlier association with MFA off gave status {verified['Status']!r}"
    )
    refused = _refusal(lambda: idp.associate_software_token(AccessToken=token))
    assert refused == ("SoftwareTokenMFANotFoundException",
                       "Software Token MFA has not been enabled by the userPool."), (
        f"a new association while the pool has MFA off gave {refused!r}"
    )
    while_off = sign_in()
    assert "ChallengeName" not in while_off and while_off["AuthenticationResult"]["AccessToken"], (
        f"sign-in with pool MFA off answered challenge {while_off.get('ChallengeName')!r}"
    )

    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    # No new verification: the preference is accepted only for a token already verified.
    idp.set_user_mfa_preference(
        AccessToken=token,
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    assert (user.get("UserMFASettingList"), user.get("PreferredMfaSetting")) == (
        ["SOFTWARE_TOKEN_MFA"], "SOFTWARE_TOKEN_MFA"), (
        f"MFA settings after re-enabling: {user.get('UserMFASettingList')!r} / "
        f"{user.get('PreferredMfaSetting')!r}"
    )
    challenge = sign_in()
    assert challenge.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"sign-in after re-enabling answered challenge {challenge.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
