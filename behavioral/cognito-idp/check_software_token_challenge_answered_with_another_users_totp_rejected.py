"""software-token-challenge-answered-with-another-users-totp-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "software-token-challenge-answered-with-another-users-totp-rejected"
GROUP = "software-token-mfa"
SERVICES = ["cognito-idp"]

_PASSWORD = "Wd5&hGc1-Rn8qTs"


def _code(seed: str, step: int) -> str:
    """RFC 6238 six-digit HMAC-SHA1 code of the 30-second ``step`` for a base32 seed."""
    key = base64.b32decode(seed.upper() + "=" * (-len(seed) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 0x0F
    return f"{(int.from_bytes(mac[at:at + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def _step() -> int:
    return int(time.time() // 30)


def _next_step(ctx, after: int) -> int:
    """Poll the clock until the TOTP step passes ``after``; a code is accepted once per step."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(45.0, left - 30 if left is not None else 45.0)
    while _step() <= after:
        if time.monotonic() > deadline:
            raise AssertionError("the TOTP step did not advance within its 30-second period")
        time.sleep(1)
    return _step()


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


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SOFTWARE_TOKEN_MFA challenge from InitiateAuth refuses a valid code of another user's secret
    with CodeMismatchException and issues no tokens; the same session then accepts the user's own
    code, so a TOTP is bound to the user it was enrolled for."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totpbind-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-totpbind-app-"),
        GenerateSecret=False, ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    def _sign_in(user):
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
        )

    seeds = {}
    for role in ("holder", "other"):
        user = ctx.unique_name(f"sim2real-totp-{role}-")
        idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
        ctx.on_cleanup(_gone_ok(lambda u=user: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
                                "UserNotFoundException", "ResourceNotFoundException"))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD,
                                    Permanent=True)
        token = _sign_in(user)["AuthenticationResult"]["AccessToken"]
        seed = idp.associate_software_token(AccessToken=token)["SecretCode"]
        enrolled_at = _step()
        verified = idp.verify_software_token(AccessToken=token, UserCode=_code(seed, enrolled_at))
        assert verified["Status"] == "SUCCESS", f"enrolling {role} answered {verified['Status']!r}"
        idp.set_user_mfa_preference(
            AccessToken=token, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
        )
        seeds[role] = (user, seed, enrolled_at)

    holder, holder_seed, holder_enrolled = seeds["holder"]
    _, other_seed, _ = seeds["other"]
    start = _sign_in(holder)
    assert start.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"an enrolled user's sign-in answered {start.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in start, f"tokens before the MFA answer: {sorted(start)!r}"

    step = _step()
    # Codes from two independent seeds can coincide; a coincident step proves nothing.
    if _code(other_seed, step) == _code(holder_seed, step):
        step = _next_step(ctx, step)
    foreign = _code(other_seed, step)
    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA", Session=start["Session"],
        ChallengeResponses={"USERNAME": holder, "SOFTWARE_TOKEN_MFA_CODE": foreign},
    ))
    assert got == ("CodeMismatchException", "Invalid code received for user"), (
        f"another user's TOTP was refused with {got!r}"
    )

    # The holder's enrolment code is spent for its step; answer with a later step's code.
    own_step = _step() if _step() > holder_enrolled else _next_step(ctx, holder_enrolled)
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA", Session=start["Session"],
        ChallengeResponses={"USERNAME": holder, "SOFTWARE_TOKEN_MFA_CODE": _code(holder_seed, own_step)},
    )
    assert "ChallengeName" not in done, f"the holder's own code led to {done.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == holder, "the tokens issued after MFA belong to a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
