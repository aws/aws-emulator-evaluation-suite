"""mfa-setup-session-verify-for-a-deleted-user-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-setup-session-verify-for-a-deleted-user-rejected"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_PASSWORD = "Hb3@kPw9!sVn5Tq1"
_PERIOD = 30


def _otp_now(secret: str) -> str:
    """RFC 6238 TOTP for ``secret`` (base32, SHA-1, six digits), taken with 5 s of its step left."""
    while _PERIOD - (time.time() % _PERIOD) < 5:
        time.sleep(1)  # fixed-wait: lets a 30 s TOTP step roll over
    counter = int(time.time() // _PERIOD)
    raw = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(raw, struct.pack(">Q", counter), hashlib.sha1).digest()
    start = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[start:start + 4])[0] & 0x7FFFFFFF
    return str(number % 1_000_000).zfill(6)


def _code_and_message(fn) -> tuple[str, str]:
    """What ``fn`` is refused with, as (code, message); a success raises with its response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _swallow_missing(undo, *codes: str):
    """Cleanup that runs ``undo`` and tolerates only the given not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _go


def _setup_session(idp, ctx, pool_id: str, client_id: str, username: str) -> tuple[str, str]:
    """Start a first sign-in for a new user and associate a token; return (secret, session)."""
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_swallow_missing(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)
    start = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    assert start.get("ChallengeName") == "MFA_SETUP", (
        f"sign-in under required MFA answered challenge {start.get('ChallengeName')!r}, "
        "expected 'MFA_SETUP'"
    )
    assoc = idp.associate_software_token(Session=start["Session"])
    return assoc["SecretCode"], assoc["Session"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """During the MFA_SETUP challenge, a correct code sent with the session of a user deleted
    mid-setup is refused as user-not-found, while a live twin's session verifies and signs in.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-mfasetup-"),
        MfaConfiguration="OFF",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_swallow_missing(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                    "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="ON",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="setup-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    twin = ctx.unique_name("sim2real-twin-")
    leaver = ctx.unique_name("sim2real-leaver-")
    twin_secret, twin_session = _setup_session(idp, ctx, pool_id, client_id, twin)
    leaver_secret, leaver_session = _setup_session(idp, ctx, pool_id, client_id, leaver)

    idp.admin_delete_user(UserPoolId=pool_id, Username=leaver)
    missing = _code_and_message(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=leaver))
    assert missing == ("UserNotFoundException", "User does not exist."), (
        f"the deleted user still reads back: {missing!r}"
    )

    refused = _code_and_message(lambda: idp.verify_software_token(
        Session=leaver_session, UserCode=_otp_now(leaver_secret)))
    assert refused == ("UserNotFoundException", "User does not exist."), (
        f"verifying through the deleted user's setup session gave {refused!r}, "
        "expected ('UserNotFoundException', 'User does not exist.')"
    )

    ok = idp.verify_software_token(Session=twin_session, UserCode=_otp_now(twin_secret))
    assert ok["Status"] == "SUCCESS", f"the live twin's code gave status {ok.get('Status')!r}"
    done = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="MFA_SETUP",
        Session=ok["Session"], ChallengeResponses={"USERNAME": twin},
    )
    assert "AccessToken" in done.get("AuthenticationResult", {}), (
        f"completing MFA_SETUP for the live twin issued no tokens: {sorted(done)!r}"
    )
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert who["Username"] == twin, "the issued access token resolves to a different user"
    again = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": twin, "PASSWORD": _PASSWORD},
    )
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the twin's next sign-in answered challenge {again.get('ChallengeName')!r}, "
        "expected 'SOFTWARE_TOKEN_MFA' for the token registered during setup"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
