"""software-token-answer-after-the-token-is-deleted-mid-challenge-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "software-token-answer-after-the-token-is-deleted-mid-challenge-rejected"
GROUP = "auth-challenge"
SERVICES = ["cognito-idp"]

_PASSWORD = "Totp#Subject8word"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _step() -> int:
    return int(time.time()) // 30


def _totp(secret: str, step: int) -> str:
    """RFC 6238 six-digit SHA-1 code of the base32 ``secret`` for 30-second ``step``."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _next_step(after: int) -> int:
    """Wait until the TOTP step after ``after`` begins, so a code is never reused within its step."""
    deadline = time.monotonic() + 40
    while _step() <= after:
        if time.monotonic() > deadline:
            raise AssertionError("the clock did not reach the next 30-second step within 40 s")
        time.sleep(1)
    return _step()


def _enrol(idp, client_id: str, name: str) -> tuple[str, int]:
    """Associate and verify a TOTP token for ``name``; return its secret and the step used."""
    token = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": name, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=token)["SecretCode"]
    assert re.fullmatch(r"[A-Z2-7]+=*", secret), f"TOTP secret for {name} is not base32"
    step = _step()
    for _ in range(2):
        try:
            verified = idp.verify_software_token(AccessToken=token, UserCode=_totp(secret, step))
            break
        except ClientError as exc:
            # A code computed at a step boundary is retried once with the next step's code.
            if exc.response["Error"]["Code"] != "EnableSoftwareTokenMFAException":
                raise
            step = _next_step(step)
    else:
        raise AssertionError(f"VerifySoftwareToken refused both codes for {name}")
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken for {name} answered {verified!r}"
    idp.set_user_mfa_preference(
        AccessToken=token, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True}
    )
    return secret, step


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Answering a SOFTWARE_TOKEN_MFA challenge after an admin deletes the user's TOTP token is refused
    with SoftwareTokenMFANotFoundException, and the user's next sign-in issues tokens with no challenge.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-totpdel-"),
        Policies={"PasswordPolicy": {"MinimumLength": 10}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<alphanumerics>"
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="totpdel-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_ADMIN_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]+", client_id), f"app client id {client_id!r} is not lowercase alphanumerics"

    secrets = {}
    last_step = 0
    for name in ("steady-user", "stripped-user"):
        idp.admin_create_user(UserPoolId=pool_id, Username=name,
                              TemporaryPassword=_PASSWORD, MessageAction="SUPPRESS")
        ctx.on_cleanup(_teardown(lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n),
                                 "UserNotFoundException", "ResourceNotFoundException"))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_PASSWORD,
                                    Permanent=True)
        secrets[name], used = _enrol(idp, client_id, name)
        last_step = max(last_step, used)

    sessions = {}
    for name in secrets:
        started = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": _PASSWORD},
        )
        assert started.get("ChallengeName") == "SOFTWARE_TOKEN_MFA" and started.get("Session"), (
            f"{name} with a preferred TOTP token should be challenged SOFTWARE_TOKEN_MFA, got "
            f"{started.get('ChallengeName')!r}"
        )
        sessions[name] = started["Session"]

    idp.admin_delete_software_token(UserPoolId=pool_id, Username="stripped-user")

    step = _next_step(last_step)

    # Positive control: the twin user answers its challenge with a current code and is signed in.
    done = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=sessions["steady-user"],
        ChallengeResponses={"USERNAME": "steady-user",
                            "SOFTWARE_TOKEN_MFA_CODE": _totp(secrets["steady-user"], step)},
    )
    assert "ChallengeName" not in done, f"control answer led to another challenge {done.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == "steady-user", f"control access token resolves to {me['Username']!r}"

    got = _refusal(lambda: idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=sessions["stripped-user"],
        ChallengeResponses={"USERNAME": "stripped-user",
                            "SOFTWARE_TOKEN_MFA_CODE": _totp(secrets["stripped-user"], step)},
    ))
    expected = ("SoftwareTokenMFANotFoundException", "Software Token MFA does not exist for the user.")
    assert got == expected, f"answer after the token was deleted gave {got!r}, expected {expected!r}"

    stripped = idp.admin_get_user(UserPoolId=pool_id, Username="stripped-user")
    assert "SOFTWARE_TOKEN_MFA" not in stripped.get("UserMFASettingList", []), (
        f"deleted token still listed: {stripped.get('UserMFASettingList')!r}"
    )
    steady = idp.admin_get_user(UserPoolId=pool_id, Username="steady-user")
    assert steady.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"control user's MFA settings are {steady.get('UserMFASettingList')!r}"
    )

    again = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "stripped-user", "PASSWORD": _PASSWORD},
    )
    assert "ChallengeName" not in again and again["AuthenticationResult"].get("AccessToken"), (
        f"sign-in without a TOTP token should issue tokens, got challenge {again.get('ChallengeName')!r}"
    )
    who = idp.get_user(AccessToken=again["AuthenticationResult"]["AccessToken"])
    assert who["Username"] == "stripped-user", f"re-issued access token resolves to {who['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
