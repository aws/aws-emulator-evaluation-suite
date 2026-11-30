"""associate-software-token-parallel-losers-refused-concurrent-modification."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-software-token-parallel-losers-refused-concurrent-modification"
GROUP = "software-token-mfa"
SERVICES = ["cognito-idp"]

_PASSWORD = "Corr3ct-Horse-Battery!"
_BUSY = "Only one request to update user MFA settings can be processed at a time."
_CALLERS = 6
# A TOTP secret is base32 text of at least 16 characters.
_SECRET_SHAPE = re.compile(r"[A-Z2-7]{16,}")


def _outcome(call):
    """('ok', answer) for a success, else ('refused', (code, message))."""
    try:
        return "ok", call()
    except ClientError as exc:
        return "refused", (exc.response["Error"]["Code"], exc.response["Error"]["Message"])


def _gone_ok(delete, *missing_codes):
    """Cleanup that runs delete() and tolerates only the resource's own not-found codes."""

    def _do():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _do


def _totp(secret_b32, at):
    """RFC 6238 six-digit code for a base32 secret at Unix time `at` (30 s step, SHA-1)."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(at) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Parallel AssociateSoftwareToken calls for one user each either return a secret or are refused
    with ConcurrentModificationException; a later serialized association then verifies with TOTP."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-pool-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-totp-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    user = ctx.unique_name("sim2real-totp-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
            "UserNotFoundException", "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)
    token = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]

    with ThreadPoolExecutor(max_workers=_CALLERS) as workers:
        outcomes = list(workers.map(
            lambda _: _outcome(lambda: idp.associate_software_token(AccessToken=token)),
            range(_CALLERS),
        ))
    winners = [answer for kind, answer in outcomes if kind == "ok"]
    losers = [answer for kind, answer in outcomes if kind == "refused"]
    assert winners, f"no parallel AssociateSoftwareToken call succeeded: {losers!r}"
    shapes = [_SECRET_SHAPE.fullmatch(w.get("SecretCode") or "") is not None for w in winners]
    assert all(shapes), (
        f"successful associations returned secrets that are not base32 of 16+ characters: "
        f"{[len(w.get('SecretCode') or '') for w in winners]} characters, base32 {shapes}"
    )
    unexpected = [r for r in losers if r != ("ConcurrentModificationException", _BUSY)]
    assert not unexpected, f"parallel associations were refused other than as busy: {unexpected!r}"

    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]
    verdict = None
    for attempt in range(2):
        now = time.time()
        status = _outcome(lambda: idp.verify_software_token(
            AccessToken=token, UserCode=_totp(secret, now), FriendlyDeviceName="parallel-check"
        ))
        verdict = status
        if status[0] == "ok" or attempt == 1:
            break
        # A code computed at the very end of its 30 s step can expire in flight: retry the next step.
        time.sleep(30 - (now % 30) + 1)
    assert verdict[0] == "ok" and verdict[1].get("Status") == "SUCCESS", (
        f"the serialized association's TOTP code did not verify: {verdict!r}"
    )
    idp.set_user_mfa_preference(
        AccessToken=token, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True}
    )
    settings = idp.get_user(AccessToken=token).get("UserMFASettingList", [])
    assert settings == ["SOFTWARE_TOKEN_MFA"], (
        f"after verifying and enabling the token the user's MFA settings are {settings!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
