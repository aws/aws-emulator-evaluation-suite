"""unverified-second-totp-secret-rejected-at-sign-in-challenge."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unverified-second-totp-secret-rejected-at-sign-in-challenge"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_PASSWORD = "Harbor-Compass-73!"
_MISMATCH = ("CodeMismatchException", "Invalid code received for user")


def _teardown(undo, *not_found):
    """A cleanup where a failed delete raises; only the named not-found codes mean gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, but it returned {got!r}")


def _totp(secret_b32: str, after_step: int) -> tuple[int, str]:
    """(step, RFC 6238 code) for a step after ``after_step`` with at least 5 s left in it."""
    while int(time.time() // 30) <= after_step or 30 - time.time() % 30 < 5:
        time.sleep(30 - time.time() % 30 + 0.5)  # fixed-wait: one use per 30 s TOTP step
    step = int(time.time() // 30)
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return step, f"{value % 1_000_000:06d}"


def _enrolled_user(ctx, idp):
    """A pool with optional TOTP MFA and one user enrolled in and preferring it.

    Returns (pool, client, user, access token, secret, step of the verifying code).
    """
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-totpswap-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                                 SoftwareTokenMfaConfiguration={"Enabled": True})
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="authenticator-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException",
    ))
    username = "night-shift-operator"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda p=pool_id: idp.admin_delete_user(UserPoolId=p, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)
    token = _sign_in(idp, pool_id, client_id, username)["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]
    step, code = _totp(secret, -1)
    status = idp.verify_software_token(AccessToken=token, UserCode=code)["Status"]
    assert status == "SUCCESS", f"verifying the first authenticator answered Status {status!r}"
    idp.set_user_mfa_preference(AccessToken=token,
                                SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True})
    return pool_id, client_id, username, token, secret, step


def _sign_in(idp, pool_id: str, client_id: str, username: str) -> dict:
    """An AdminInitiateAuth password sign-in; the answer carries tokens or a challenge."""
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )


def _answer(idp, pool_id: str, client_id: str, username: str, code: str):
    """A fresh sign-in's SOFTWARE_TOKEN_MFA challenge, as a call answering it with ``code``."""
    challenge = _sign_in(idp, pool_id, client_id, username)
    assert challenge.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the enrolled user's sign-in answered challenge {challenge.get('ChallengeName')!r}"
    )
    return lambda: idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=challenge["Session"],
        ChallengeResponses={"USERNAME": username, "SOFTWARE_TOKEN_MFA_CODE": code},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An associated but never verified second authenticator does not displace the enrolled one:
    its code is refused at the sign-in challenge, while the enrolled secret's code signs in.
    """
    idp = ctx.client("cognito-idp")
    pool_id, client_id, username, token, enrolled, step = _enrolled_user(ctx, idp)

    pending = idp.associate_software_token(AccessToken=token)["SecretCode"]
    assert pending != enrolled, "a second association returned the enrolled TOTP secret again"

    step, pending_code = _totp(pending, step)
    got = _refusal(_answer(idp, pool_id, client_id, username, pending_code))
    assert got == _MISMATCH, (
        f"answering the challenge with the unverified authenticator's code gave {got!r}, "
        f"expected {_MISMATCH!r}"
    )
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    kept = (user.get("UserMFASettingList"), user.get("PreferredMfaSetting"))
    assert kept == (["SOFTWARE_TOKEN_MFA"], "SOFTWARE_TOKEN_MFA"), (
        f"after the pending association the user lists {kept[0]!r} preferring {kept[1]!r}"
    )

    _, enrolled_code = _totp(enrolled, step)
    done = _answer(idp, pool_id, client_id, username, enrolled_code)()
    access = done.get("AuthenticationResult", {}).get("AccessToken")
    assert access, f"the enrolled authenticator's code issued no tokens: {sorted(done)!r}"
    who = idp.get_user(AccessToken=access)["Username"]
    assert who == username, f"the challenge's access token belongs to {who!r}, not {username!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
