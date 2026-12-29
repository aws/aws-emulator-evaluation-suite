"""software-token-mfa-answer-after-client-drops-password-flow-completes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "software-token-mfa-answer-after-client-drops-password-flow-completes"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

WITH_PASSWORD = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_USER_SRP_AUTH"]
WITHOUT_PASSWORD = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"]
PERIOD_S = 30
CLIENT_ID = re.compile(r"[0-9a-z]{1,128}")
SECRET_CODE = re.compile(r"[A-Za-z2-7]{16,}")
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def _undo_unless_gone(undo, *gone: str):
    """Cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal_of(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; it raises when the call is accepted instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got an answer with keys {sorted(out)!r}")


def _code_for(secret_b32: str, counter: int) -> str:
    """Six-digit RFC 6238 code of ``counter`` for a base32 secret."""
    raw = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    digest = hmac.new(raw, struct.pack(">Q", counter), hashlib.sha1).digest()
    start = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF
    return str(number % 1_000_000).zfill(6)


def _next_code(secret_b32: str, used: list[int]) -> str:
    """A code from a later time step than any used before, since an accepted code is single-use."""
    limit = time.monotonic() + 2 * PERIOD_S + 10
    while True:
        counter = int(time.time()) // PERIOD_S
        if not used or counter > used[-1]:
            used.append(counter)
            return _code_for(secret_b32, counter)
        if time.monotonic() > limit:
            raise AssertionError(f"the clock never reached a new TOTP step after {used[-1]}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The app client's USER_PASSWORD_AUTH gate applies when sign-in starts: once dropped a fresh start
    is refused, while a SOFTWARE_TOKEN_MFA challenge it issued before is still answered with tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totpdrop-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo_unless_gone(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                     "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool), f"the pool id reads {pool!r}"
    idp.set_user_pool_mfa_config(
        UserPoolId=pool,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-totpdrop-app-"),
        ExplicitAuthFlows=WITH_PASSWORD, GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    assert CLIENT_ID.fullmatch(app), f"the app client id reads {app!r}"

    person = ctx.unique_name("sim2real-totpdrop-user-")
    secret_word = "Xd4%" + secrets.token_hex(6) + "Qn"
    idp.admin_create_user(UserPoolId=pool, Username=person, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=person, Password=secret_word, Permanent=True)

    def password_start() -> dict:
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": person, "PASSWORD": secret_word},
        )

    tokens = password_start()["AuthenticationResult"]["AccessToken"]
    assert JWT.fullmatch(tokens), "the first sign-in's access token is not a three-part JWT"
    seed = idp.associate_software_token(AccessToken=tokens)["SecretCode"]
    assert SECRET_CODE.fullmatch(seed), "the authenticator secret is not a base32 string"
    used: list[int] = []
    enrolled = idp.verify_software_token(AccessToken=tokens, UserCode=_next_code(seed, used))
    assert enrolled["Status"] == "SUCCESS", f"enrolling the authenticator answered {enrolled!r}"
    idp.set_user_mfa_preference(
        AccessToken=tokens, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )

    pending = password_start()
    assert pending.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the enrolled user's password sign-in answered {pending.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in pending, "tokens came back before the TOTP answer"
    session = pending.get("Session")
    assert isinstance(session, str) and len(session) >= 20, "the TOTP challenge carries no session"

    idp.update_user_pool_client(UserPoolId=pool, ClientId=app, ExplicitAuthFlows=WITHOUT_PASSWORD)
    stored = idp.describe_user_pool_client(UserPoolId=pool, ClientId=app)["UserPoolClient"]
    assert sorted(stored["ExplicitAuthFlows"]) == WITHOUT_PASSWORD, (
        f"the narrowed client stores flows {sorted(stored['ExplicitAuthFlows'])!r}"
    )

    fresh = _refusal_of(password_start)
    assert fresh == ("InvalidParameterException", "USER_PASSWORD_AUTH flow not enabled for this client"), (
        f"a fresh USER_PASSWORD_AUTH start on the narrowed client answered {fresh!r}"
    )

    answered = idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="SOFTWARE_TOKEN_MFA", Session=session,
        ChallengeResponses={"USERNAME": person, "SOFTWARE_TOKEN_MFA_CODE": _next_code(seed, used)},
    )
    issued = answered.get("AuthenticationResult") or {}
    assert issued.get("AccessToken"), (
        f"the pending TOTP answer after the flow was dropped returned {sorted(answered)!r}"
    )
    who = idp.get_user(AccessToken=issued["AccessToken"])["Username"]
    assert who == person, f"the access token from the pending answer names {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
