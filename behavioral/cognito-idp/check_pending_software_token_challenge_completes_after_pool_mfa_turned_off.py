"""pending-software-token-challenge-completes-after-pool-mfa-turned-off."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-software-token-challenge-completes-after-pool-mfa-turned-off"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_PASSWORD = "Hb6!uYr3#kTn8w"
_STEP_S = 30


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only ``codes`` as already deleted and raises on anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _code_at(secret_b32: str, step: int) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1) for time step ``step``."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def _unused_step(ctx, spent: set) -> int:
    """The current time step once it differs from every step already spent on a code."""
    deadline = time.monotonic() + max(5.0, min(_STEP_S + 5.0, _time_left(ctx) - 30.0))
    while True:
        step = int(time.time()) // _STEP_S
        if step not in spent:
            spent.add(step)
            return step
        if time.monotonic() > deadline:
            raise AssertionError(f"no new TOTP step began; steps spent {sorted(spent)!r}")
        time.sleep(1)


def _sign_in(idp, client_id: str, username: str) -> dict:
    return idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Turning pool MFA off leaves an already issued SOFTWARE_TOKEN_MFA challenge answerable,
    while each sign-in started after the change gets tokens with no challenge.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfaoff-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="otp-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )

    username = "otp-user"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )
    first = _sign_in(idp, client_id, username)["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=first)["SecretCode"]
    spent: set = set()
    verified = idp.verify_software_token(
        AccessToken=first, UserCode=_code_at(secret, _unused_step(ctx, spent))
    )
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken answered {verified['Status']!r}"
    idp.set_user_mfa_preference(
        AccessToken=first, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True}
    )

    pending = _sign_in(idp, client_id, username)
    assert pending.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"a TOTP-enrolled user should be challenged, got {pending.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in pending, "tokens were issued alongside the challenge"

    idp.set_user_pool_mfa_config(UserPoolId=pool_id, MfaConfiguration="OFF")
    config = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert config["MfaConfiguration"] == "OFF", (
        f"pool MFA should read OFF, got {config['MfaConfiguration']!r}"
    )

    answered = idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=pending["Session"],
        ChallengeResponses={
            "USERNAME": username,
            "SOFTWARE_TOKEN_MFA_CODE": _code_at(secret, _unused_step(ctx, spent)),
        },
    )
    token = answered.get("AuthenticationResult", {}).get("AccessToken")
    assert token, f"the pending challenge issued no access token: {sorted(answered)!r}"
    assert idp.get_user(AccessToken=token)["Username"] == username, (
        "the token from the pending challenge does not belong to the user"
    )

    later = _sign_in(idp, client_id, username)
    assert "ChallengeName" not in later, (
        f"a sign-in after MFA was turned off was still challenged: {later.get('ChallengeName')!r}"
    )
    assert later.get("AuthenticationResult", {}).get("AccessToken"), (
        f"a sign-in after MFA was turned off issued no tokens: {sorted(later)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
