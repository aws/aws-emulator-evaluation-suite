"""new-password-challenge-leads-to-mfa-setup-that-issues-tokens."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-challenge-leads-to-mfa-setup-that-issues-tokens"
GROUP = "mfa-setup"
SERVICES = ["cognito-idp"]

_FIRST = "Tz6!kVb3-Qm9wLe"
_CHOSEN = "Hy2@pXr7-Jc5nFu"


def _otp(seed: str, step: int) -> str:
    """Six-digit HMAC-SHA1 TOTP (RFC 6238) of 30-second ``step`` for a base32 seed."""
    key = base64.b32decode(seed.upper() + "=" * (-len(seed) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 0x0F
    return f"{(int.from_bytes(mac[at:at + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def _await_step_after(ctx, spent: int) -> int:
    """Poll the clock until the TOTP step passes ``spent``; Cognito accepts a code once per step."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(45.0, left - 30 if left is not None else 45.0)
    while int(time.time() // 30) <= spent:
        if time.monotonic() > deadline:
            raise AssertionError("the TOTP step did not advance within its 30-second period")
        time.sleep(1)
    return int(time.time() // 30)


def _refusal(call):
    """(code, message) the call is refused with; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {sorted(got)!r}")


def _gone_ok(undo, *codes: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With TOTP MFA required, an admin-created user's InitiateAuth answers NEW_PASSWORD_REQUIRED, the
    new password answers MFA_SETUP rather than tokens, and enrolling through that session issues
    tokens; afterwards only the chosen password signs in, and it asks for SOFTWARE_TOKEN_MFA."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-npmfa-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="ON", SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-npmfa-app-"),
        GenerateSecret=False, ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))
    user = ctx.unique_name("sim2real-npmfa-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, TemporaryPassword=_FIRST,
                          MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                            "UserNotFoundException", "ResourceNotFoundException"))

    def _sign_in(password):
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )

    first = _sign_in(_FIRST)
    assert first.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a temporary-password sign-in answered {first.get('ChallengeName')!r}"
    )
    renewed = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=first["Session"],
        ChallengeResponses={"USERNAME": user, "NEW_PASSWORD": _CHOSEN},
    )
    assert renewed.get("ChallengeName") == "MFA_SETUP", (
        f"the new password answered {renewed.get('ChallengeName')!r}, expected MFA_SETUP"
    )
    assert "AuthenticationResult" not in renewed, f"tokens before MFA setup: {sorted(renewed)!r}"

    assoc = idp.associate_software_token(Session=renewed["Session"])
    seed = assoc["SecretCode"]
    enrolled_at = int(time.time() // 30)
    verified = idp.verify_software_token(Session=assoc["Session"], UserCode=_otp(seed, enrolled_at))
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken answered {verified['Status']!r}"
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="MFA_SETUP", Session=verified["Session"],
        ChallengeResponses={"USERNAME": user},
    )
    assert "ChallengeName" not in done, f"MFA_SETUP led to {done.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == user, "the tokens after MFA setup belong to a different user"
    stored = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    assert stored["UserStatus"] == "CONFIRMED", f"the user is {stored['UserStatus']!r}"

    got = _refusal(lambda: _sign_in(_FIRST))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the replaced temporary password was refused with {got!r}"
    )
    again = _sign_in(_CHOSEN)
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the chosen password answered {again.get('ChallengeName')!r}, expected SOFTWARE_TOKEN_MFA"
    )
    step = _await_step_after(ctx, enrolled_at)
    final = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA", Session=again["Session"],
        ChallengeResponses={"USERNAME": user, "SOFTWARE_TOKEN_MFA_CODE": _otp(seed, step)},
    )
    who = idp.get_user(AccessToken=final["AuthenticationResult"]["AccessToken"])
    assert who["Username"] == user, "the enrolled TOTP signed in a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
