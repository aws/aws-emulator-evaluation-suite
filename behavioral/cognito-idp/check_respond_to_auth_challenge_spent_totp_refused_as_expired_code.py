"""respond-to-auth-challenge-spent-totp-refused-as-expired-code."""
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

CHECK = "respond-to-auth-challenge-spent-totp-refused-as-expired-code"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_STEP_S = 30
_SPENT = ("ExpiredCodeException", "Your software token has already been used once.")
_POOL_ID = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d_[0-9A-Za-z]+$")
_CLIENT_ID = re.compile(r"^[a-z0-9]{20,32}$")
_SECRET = re.compile(r"^[A-Z2-7]{32,}=*$")


def _totp(secret_b32: str, step: int) -> str:
    """RFC 6238 SHA-1, 6 digits, for the given 30 s time step."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def _roomy_step(after: int = -1, room_s: float = 20.0) -> int:
    """The first time step later than ``after`` with at least ``room_s`` seconds still left in it."""
    for _ in range(60):
        now = time.time()
        step = int(now // _STEP_S)
        if step > after and (step + 1) * _STEP_S - now >= room_s:
            return step
        time.sleep(min(2.0, max(0.2, (step + 1) * _STEP_S - now)))
    raise AssertionError(f"no {room_s}s-roomy time step after step {after} within the wait")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


# timing:real-time — ttl: 30 s https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A TOTP code that already completed one SOFTWARE_TOKEN_MFA challenge is refused when another
    session answers with it (ExpiredCodeException, exact message) and that session gets no tokens;
    the next step's code then completes the refused session for the same user."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-totpspent-"),
        MfaConfiguration="OFF",
        UserPoolTags={"sim2real": "totp-spent"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert _POOL_ID.fullmatch(pool_id), f"user pool id has an unexpected form: {pool_id!r}"

    mfa = idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    assert mfa["MfaConfiguration"] == "OPTIONAL", f"pool MFA mode is {mfa['MfaConfiguration']!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="totp-spent-app",
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert _CLIENT_ID.fullmatch(client_id), f"app client id has an unexpected form: {client_id!r}"

    username = "totp-spent-member"
    password = "Tq7!" + secrets.token_hex(8) + "zW"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    def sign_in() -> dict:
        return idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                 AuthParameters={"USERNAME": username, "PASSWORD": password})

    first = sign_in()
    access = first["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=access)["SecretCode"]
    assert _SECRET.fullmatch(secret), f"software token secret is not base32 of 32+ chars: {len(secret)}"

    enrol_step = _roomy_step(room_s=5.0)
    verified = idp.verify_software_token(AccessToken=access, UserCode=_totp(secret, enrol_step),
                                         FriendlyDeviceName="totp-spent-device")
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken status {verified['Status']!r}"
    idp.set_user_mfa_preference(AccessToken=access,
                                SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True})

    # Both challenges are answered inside one roomy step, so the second sees the same code.
    step = _roomy_step(after=enrol_step)
    code = _totp(secret, step)
    session_a, session_b = sign_in(), sign_in()
    for name, started in (("A", session_a), ("B", session_b)):
        assert started.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
            f"sign-in {name} should be challenged for the software token, got "
            f"{started.get('ChallengeName')!r}"
        )
        assert "AuthenticationResult" not in started, f"sign-in {name} issued tokens before MFA"

    def answer(started: dict, user_code: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA", Session=started["Session"],
            ChallengeResponses={"USERNAME": username, "SOFTWARE_TOKEN_MFA_CODE": user_code},
        )

    done_a = answer(session_a, code)
    tokens_a = done_a.get("AuthenticationResult") or {}
    assert tokens_a.get("AccessToken"), f"a fresh code did not complete session A: {sorted(done_a)!r}"

    got = _refusal(lambda: answer(session_b, code))
    assert got == _SPENT, f"session B answered with the code session A spent got {got!r}, want {_SPENT!r}"

    next_step = _roomy_step(after=step, room_s=10.0)
    done_b = answer(session_b, _totp(secret, next_step))
    tokens_b = done_b.get("AuthenticationResult") or {}
    assert tokens_b.get("AccessToken"), (
        f"the next step's code did not complete the refused session B: {sorted(done_b)!r}"
    )
    who = idp.get_user(AccessToken=tokens_b["AccessToken"])
    assert who["Username"] == username, f"session B's token belongs to {who['Username']!r}"
    assert who["PreferredMfaSetting"] == "SOFTWARE_TOKEN_MFA", (
        f"the user's preferred MFA reads {who.get('PreferredMfaSetting')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
