"""admin-software-token-mfa-answer-after-client-drops-admin-password-flow-completes."""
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

CHECK = "admin-software-token-mfa-answer-after-client-drops-admin-password-flow-completes"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

ADMIN_ALLOWED = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
ADMIN_REMOVED = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"]
WINDOW_S = 30
CLIENT_ID = re.compile(r"[0-9a-z]{1,128}")
SECRET_CODE = re.compile(r"[A-Za-z2-7]{16,}")
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def _drop(undo, *absent: str):
    """Cleanup wrapper: ``undo`` errors re-raise unless their code is one of ``absent``."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _denied(fn) -> tuple[str, str]:
    """(code, message) of the refusal; a call that is accepted raises naming what it returned."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned keys {sorted(reply)!r}")


def _otp(seed: str, window: int) -> str:
    """HMAC-SHA1 time-based one-time password (six digits) for ``window``."""
    key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    mac = hmac.new(key, window.to_bytes(8, "big"), hashlib.sha1).digest()
    at = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000)


def _later_otp(seed: str, seen: list[int]) -> str:
    """A code from a window after every one already sent; Cognito accepts each code once."""
    stop = time.monotonic() + 2 * WINDOW_S + 10
    while True:
        window = int(time.time()) // WINDOW_S
        if not seen or window > max(seen):
            seen.append(window)
            return _otp(seed, window)
        if time.monotonic() > stop:
            raise AssertionError(f"no TOTP window after {max(seen)} arrived in time")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ALLOW_ADMIN_USER_PASSWORD_AUTH is checked when AdminInitiateAuth starts: after the client drops
    it a new start is refused, yet a SOFTWARE_TOKEN_MFA challenge opened before still yields tokens.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminRespondToAuthChallenge.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-admtotp-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda p=pool: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool), f"the pool id reads {pool!r}"
    idp.set_user_pool_mfa_config(
        UserPoolId=pool, MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-admtotp-app-"),
        ExplicitAuthFlows=ADMIN_ALLOWED, GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    assert CLIENT_ID.fullmatch(client), f"the app client id reads {client!r}"

    login = ctx.unique_name("sim2real-admtotp-user-")
    phrase = "Ka9&" + secrets.token_hex(6) + "Rv"
    idp.admin_create_user(UserPoolId=pool, Username=login, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=login, Password=phrase, Permanent=True)

    def admin_start() -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool, ClientId=client, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": login, "PASSWORD": phrase},
        )

    access = admin_start()["AuthenticationResult"]["AccessToken"]
    assert JWT.fullmatch(access), "the first admin sign-in's access token is not a three-part JWT"
    seed = idp.associate_software_token(AccessToken=access)["SecretCode"]
    assert SECRET_CODE.fullmatch(seed), "the authenticator secret is not a base32 string"
    seen: list[int] = []
    check = idp.verify_software_token(AccessToken=access, UserCode=_later_otp(seed, seen))
    assert check["Status"] == "SUCCESS", f"the authenticator enrolment answered {check!r}"
    idp.admin_set_user_mfa_preference(
        UserPoolId=pool, Username=login,
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )

    opened = admin_start()
    assert opened.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"AdminInitiateAuth for the enrolled user answered {opened.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in opened, "tokens were issued before the TOTP answer"
    session = opened.get("Session")
    assert isinstance(session, str) and len(session) >= 20, "the TOTP challenge carries no session"

    idp.update_user_pool_client(UserPoolId=pool, ClientId=client, ExplicitAuthFlows=ADMIN_REMOVED)
    flows = idp.describe_user_pool_client(UserPoolId=pool, ClientId=client)["UserPoolClient"][
        "ExplicitAuthFlows"
    ]
    assert sorted(flows) == ADMIN_REMOVED, f"the updated client stores {sorted(flows)!r}"

    restart = _denied(admin_start)
    assert restart == ("InvalidParameterException", "Auth flow not enabled for this client"), (
        f"a new ADMIN_USER_PASSWORD_AUTH start on the updated client answered {restart!r}"
    )

    done = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool, ClientId=client, ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=session,
        ChallengeResponses={"USERNAME": login, "SOFTWARE_TOKEN_MFA_CODE": _later_otp(seed, seen)},
    )
    granted = done.get("AuthenticationResult") or {}
    assert granted.get("AccessToken"), f"the pending admin TOTP answer returned {sorted(done)!r}"
    holder = idp.get_user(AccessToken=granted["AccessToken"])["Username"]
    assert holder == login, f"the admin-issued access token names {holder!r}, not the user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
