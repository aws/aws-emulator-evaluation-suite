"""software-token-mfa-session-answered-through-a-sibling-app-client-rejected."""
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

CHECK = "software-token-mfa-session-answered-through-a-sibling-app-client-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

ISSUING_FLOWS = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_PASSWORD_AUTH"]
SRP_ONLY_FLOWS = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"]
STEP_S = 30
CLIENT_ID = re.compile(r"[0-9a-z]{1,128}")
SECRET_CODE = re.compile(r"[A-Za-z2-7]{16,}")
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def _guarded(undo, *gone: str):
    """Cleanup that runs ``undo`` and re-raises every error but the resource's not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _totp_at(secret_b32: str, step: int) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1) for time step ``step``."""
    padded = secret_b32 + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded, casefold=True)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _unused_code(secret_b32: str, spent: set[int]) -> str:
    """A code from a time step no earlier call used; Cognito refuses a code it already accepted."""
    deadline = time.monotonic() + 2 * STEP_S + 10
    while True:
        step = int(time.time()) // STEP_S
        if step not in spent and all(step > s for s in spent):
            spent.add(step)
            return _totp_at(secret_b32, step)
        if time.monotonic() > deadline:
            raise AssertionError(f"no fresh TOTP step arrived; steps already used: {sorted(spent)!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SOFTWARE_TOKEN_MFA session is refused through any other app client of the pool, whether or
    not that client allows the password flow that opened it; the issuing client still completes it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totpcli-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool), f"the pool id reads {pool!r}"
    idp.set_user_pool_mfa_config(
        UserPoolId=pool,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )

    issuer = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-totpcli-pw-"),
        ExplicitAuthFlows=ISSUING_FLOWS, GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    srp_only = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-totpcli-srp-"),
        ExplicitAuthFlows=SRP_ONLY_FLOWS, GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]

    twin = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-totpcli-twin-"),
        ExplicitAuthFlows=ISSUING_FLOWS, GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    for named in (issuer, srp_only, twin):
        assert CLIENT_ID.fullmatch(named), f"an app client id reads {named!r}"
    assert len({issuer, srp_only, twin}) == 3, "two app clients of the pool share one id"

    member = ctx.unique_name("sim2real-totpcli-user-")
    password = "Tq7#" + secrets.token_hex(6) + "Wm"
    idp.admin_create_user(UserPoolId=pool, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=member, Password=password, Permanent=True)

    def sign_in(client_id: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": member, "PASSWORD": password},
        )

    # Enrol an authenticator app for the user while MFA is not yet required of them.
    first = sign_in(issuer)
    access = first["AuthenticationResult"]["AccessToken"]
    assert JWT.fullmatch(access), "the first sign-in's access token is not a three-part JWT"
    secret_b32 = idp.associate_software_token(AccessToken=access)["SecretCode"]
    assert SECRET_CODE.fullmatch(secret_b32), "the authenticator secret is not a base32 string"
    spent: set[int] = set()
    verified = idp.verify_software_token(AccessToken=access, UserCode=_unused_code(secret_b32, spent))
    assert verified["Status"] == "SUCCESS", f"the authenticator code was not accepted: {verified!r}"
    idp.set_user_mfa_preference(
        AccessToken=access, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )

    # The second client does not allow the password flow at all.
    gate = _refused(lambda: sign_in(srp_only))
    assert gate == ("InvalidParameterException", "USER_PASSWORD_AUTH flow not enabled for this client"), (
        f"USER_PASSWORD_AUTH on the SRP-only client answered {gate!r}"
    )

    started = sign_in(issuer)
    assert started.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"a password sign-in for an enrolled user answered {started.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in started, "tokens were issued before the TOTP answer"
    session = started["Session"]
    assert isinstance(session, str) and len(session) >= 20, "the TOTP challenge carries no session"

    crossed = _refused(lambda: idp.respond_to_auth_challenge(
        ClientId=srp_only, ChallengeName="SOFTWARE_TOKEN_MFA", Session=session,
        ChallengeResponses={"USERNAME": member,
                            "SOFTWARE_TOKEN_MFA_CODE": _unused_code(secret_b32, spent)},
    ))
    # The code is valid for the current step: the issuing client's answer below proves the secret.
    assert crossed == ("CodeMismatchException", "Invalid code or auth state for the user."), (
        f"answering the TOTP challenge through the SRP-only client gave {crossed!r}"
    )

    twin_answer = _refused(lambda: idp.respond_to_auth_challenge(
        ClientId=twin, ChallengeName="SOFTWARE_TOKEN_MFA", Session=session,
        ChallengeResponses={"USERNAME": member,
                            "SOFTWARE_TOKEN_MFA_CODE": _unused_code(secret_b32, spent)},
    ))
    assert twin_answer == ("CodeMismatchException", "Invalid code or auth state for the user."), (
        f"answering the TOTP challenge through a sibling client that allows the flow gave {twin_answer!r}"
    )

    finished = idp.respond_to_auth_challenge(
        ClientId=issuer, ChallengeName="SOFTWARE_TOKEN_MFA", Session=session,
        ChallengeResponses={"USERNAME": member,
                            "SOFTWARE_TOKEN_MFA_CODE": _unused_code(secret_b32, spent)},
    )
    result = finished.get("AuthenticationResult")
    assert result and result.get("AccessToken"), (
        f"the issuing client's TOTP answer returned {sorted(finished)!r}, not tokens"
    )
    owner = idp.get_user(AccessToken=result["AccessToken"])["Username"]
    assert owner == member, f"the issued access token names {owner!r}, not the signed-in user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
