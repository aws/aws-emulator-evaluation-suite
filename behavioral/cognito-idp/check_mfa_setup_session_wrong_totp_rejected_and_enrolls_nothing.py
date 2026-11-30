"""mfa-setup-session-wrong-totp-rejected-and-enrolls-nothing."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-setup-session-wrong-totp-rejected-and-enrolls-nothing"
GROUP = "mfa-setup"
SERVICES = ["cognito-idp"]

_PASSWORD = "Vk7#qLm2!wPz9xRt"


def _totp(secret_b32: str, step: int) -> str:
    """RFC 6238 six-digit SHA-1 code for one 30-second counter value."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _never_valid_code(secret_b32: str) -> str:
    """A six-digit code that matches no time step near now."""
    now = int(time.time()) // 30
    near = {_totp(secret_b32, now + d) for d in range(-3, 4)}
    candidate = 0
    while f"{candidate:06d}" in near:
        candidate += 1
    return f"{candidate:06d}"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _setup_session(idp, client_id: str, username: str) -> tuple[str, str]:
    """Sign in, expect MFA_SETUP, and associate a fresh secret; returns (secret, session)."""
    start = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    assert start.get("ChallengeName") == "MFA_SETUP", (
        f"MFA ON with no factor enrolled must challenge MFA_SETUP, got {start.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in start, "MFA_SETUP challenge must carry no tokens"
    assoc = idp.associate_software_token(Session=start["Session"])
    return assoc["SecretCode"], assoc["Session"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """During the MFA_SETUP challenge a wrong TOTP is refused and enrolls no factor, while the
    real code on a fresh sign-in completes setup, issues tokens and makes TOTP the next challenge.
    """
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-mfasetup-")
    pool_id = idp.create_user_pool(
        PoolName=pool_name,
        UserPoolTags={"sim2real": CHECK},
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="ON",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-mfasetup-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-mfa-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
                          TemporaryPassword=_PASSWORD)
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    secret, session = _setup_session(idp, client_id, username)
    wrong = _never_valid_code(secret)
    got = _refusal(lambda: idp.verify_software_token(Session=session, UserCode=wrong))
    assert got == ("EnableSoftwareTokenMFAException", "Code mismatch"), (
        f"a wrong TOTP during MFA_SETUP: expected EnableSoftwareTokenMFAException 'Code mismatch', "
        f"got {got!r}"
    )

    # The refused code enrolled nothing: the next sign-in is challenged MFA_SETUP again.
    secret, session = _setup_session(idp, client_id, username)
    ok = idp.verify_software_token(Session=session, UserCode=_totp(secret, int(time.time()) // 30))
    assert ok.get("Status") == "SUCCESS", f"the real TOTP must verify, got status {ok.get('Status')!r}"
    done = idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="MFA_SETUP",
        Session=ok["Session"],
        ChallengeResponses={"USERNAME": username},
    )
    result = done.get("AuthenticationResult") or {}
    assert result.get("AccessToken"), (
        f"completing MFA_SETUP must issue tokens, response keys were {sorted(done)!r}"
    )
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == username, f"tokens belong to {me['Username']!r}, expected {username!r}"
    nxt = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    assert nxt.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"once setup completed, sign-in must challenge SOFTWARE_TOKEN_MFA, got "
        f"{nxt.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in nxt, "an MFA challenge must carry no tokens"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
