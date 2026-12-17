"""software-token-challenge-still-answered-after-pool-disables-totp."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "software-token-challenge-still-answered-after-pool-disables-totp"
GROUP = "mfa"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _step() -> int:
    return int(time.time()) // 30


def _code(secret: str, step: int) -> str:
    """The RFC 6238 six-digit code (HMAC-SHA1, 30 s steps) of ``secret`` at ``step``."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _next_step(used: int) -> int:
    """Wait for the first 30 s step after ``used``; a code is accepted once per step."""
    deadline = time.monotonic() + 45
    while _step() <= used:
        assert time.monotonic() < deadline, "the TOTP step never advanced"
        time.sleep(1)
    return _step()


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After a pool turns TOTP off, a user enrolled in TOTP is still challenged for it, and the
    pending SOFTWARE_TOKEN_MFA challenge is still completed by the right code with tokens.
    """
    cog = ctx.client("cognito-idp")

    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totpoff-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    cog.set_user_pool_mfa_config(UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                                 SoftwareTokenMfaConfiguration={"Enabled": True})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-totpoff-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-totpoff-user-")
    password = "Vb8!" + secrets.token_hex(8) + "Wc"
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    cog.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    def sign_in():
        return cog.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )

    access = sign_in()["AuthenticationResult"]["AccessToken"]
    secret = cog.associate_software_token(AccessToken=access)["SecretCode"]
    used = _step()
    verified = cog.verify_software_token(AccessToken=access, UserCode=_code(secret, used))
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken answered {verified['Status']!r}"
    cog.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=username,
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )

    pending = sign_in()
    assert pending.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"with TOTP on, sign-in answered challenge {pending.get('ChallengeName')!r}"
    )

    cog.set_user_pool_mfa_config(UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                                 SoftwareTokenMfaConfiguration={"Enabled": False})
    config = cog.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert (config["MfaConfiguration"], config.get("SoftwareTokenMfaConfiguration")) == (
        "OPTIONAL", {"Enabled": False}), (
        f"the pool's MFA configuration reads {config['MfaConfiguration']!r}, "
        f"{config.get('SoftwareTokenMfaConfiguration')!r}"
    )

    used = _next_step(used)
    done = cog.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=pending["Session"],
        ChallengeResponses={"USERNAME": username, "SOFTWARE_TOKEN_MFA_CODE": _code(secret, used)},
    )
    tokens = done.get("AuthenticationResult") or {}
    assert {"AccessToken", "IdToken", "RefreshToken"} <= set(tokens), (
        f"the pending challenge answered {sorted(done)!r} with tokens {sorted(tokens)!r}"
    )
    owner = cog.get_user(AccessToken=tokens["AccessToken"])["Username"]
    assert owner == username, "the issued access token resolved to a different user"

    settings = cog.admin_get_user(UserPoolId=pool_id, Username=username)
    assert (settings.get("PreferredMfaSetting"), settings.get("UserMFASettingList")) == (
        "SOFTWARE_TOKEN_MFA", ["SOFTWARE_TOKEN_MFA"]), (
        f"the user's MFA settings read {settings.get('PreferredMfaSetting')!r}, "
        f"{settings.get('UserMFASettingList')!r}"
    )

    again = sign_in()
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"with TOTP off, the enrolled user's sign-in answered {sorted(again)!r}, "
        f"challenge {again.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
