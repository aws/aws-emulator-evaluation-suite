"""initiate-auth-software-token-mfa-challenge-completes-with-a-fresh-totp."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-software-token-mfa-challenge-completes-with-a-fresh-totp"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_SECRET = "Second-Factor-Pa55!"
_STEP_S = 30


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _totp(seed_b32: str, step: int) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1) of ``seed_b32`` for time step ``step``."""
    key = base64.b32decode(seed_b32.upper() + "=" * (-len(seed_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _next_step_after(used: int) -> int:
    """Block until a time step later than ``used`` with at least 5 s left in it."""
    deadline = time.monotonic() + 2 * _STEP_S + 10
    while True:
        now = time.time()
        step = int(now // _STEP_S)
        if step > used and now % _STEP_S < _STEP_S - 5:
            return step
        if time.monotonic() > deadline:
            raise AssertionError(f"the clock never left TOTP step {used}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A user who verified and prefers a TOTP authenticator is challenged with SOFTWARE_TOKEN_MFA
    after the password; a wrong code is refused without tokens, and a code computed from the
    associated secret completes sign-in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-"),
        UserPoolTags={"sim2real": CHECK},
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
        ClientName="totp-signin",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "authenticator-owner"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET,
                                Permanent=True)
    creds = {"USERNAME": user, "PASSWORD": _SECRET}

    first = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                              AuthParameters=creds)
    assert "ChallengeName" not in first, (
        f"before enrolment sign-in raised {first.get('ChallengeName')!r}"
    )
    access = first["AuthenticationResult"]["AccessToken"]

    seed = idp.associate_software_token(AccessToken=access)["SecretCode"]
    used = int(time.time() // _STEP_S)
    verified = idp.verify_software_token(AccessToken=access, UserCode=_totp(seed, used),
                                         FriendlyDeviceName="check-authenticator")
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken answered {verified['Status']!r}"
    idp.set_user_mfa_preference(
        AccessToken=access,
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )

    def challenge() -> dict:
        out = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                AuthParameters=creds)
        assert out.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
            f"after enrolment sign-in answered challenge {out.get('ChallengeName')!r}"
        )
        assert "AuthenticationResult" not in out, "tokens were issued before the second factor"
        return out

    # A code no time step near now produces, so the refusal is about the code alone.
    near = {_totp(seed, k) for k in range(used - 2, used + 5)}
    wrong_code = next(c for c in (f"{n:06d}" for n in range(123456, 1_000_000, 111111))
                      if c not in near)
    refused = challenge()
    try:
        out = idp.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="SOFTWARE_TOKEN_MFA",
            Session=refused["Session"],
            ChallengeResponses={"USERNAME": user, "SOFTWARE_TOKEN_MFA_CODE": wrong_code},
        )
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a wrong TOTP code was accepted, returning keys {sorted(out)!r}")
    assert err == ("CodeMismatchException", "Invalid code received for user"), (
        f"a wrong TOTP code answered {err!r}"
    )

    second = challenge()
    # fixed-wait: a TOTP code already accepted is not accepted again, so the sign-in answers with
    # the code of a 30 s time step after the one that verified the enrolment (RFC 6238).
    step = _next_step_after(used)
    done = idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=second["Session"],
        ChallengeResponses={"USERNAME": user, "SOFTWARE_TOKEN_MFA_CODE": _totp(seed, step)},
    )
    assert "ChallengeName" not in done, (
        f"a valid TOTP led to a further challenge {done.get('ChallengeName')!r}"
    )
    token = done["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=token)
    assert me["Username"] == user, f"the MFA sign-in token belongs to {me['Username']!r}"
    assert me.get("PreferredMfaSetting") == "SOFTWARE_TOKEN_MFA", (
        f"preferred MFA reads {me.get('PreferredMfaSetting')!r}"
    )
    assert me.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"MFA setting list reads {me.get('UserMFASettingList')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
