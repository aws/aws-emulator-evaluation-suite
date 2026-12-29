"""mfa-setup-answer-completes-after-client-drops-password-flow."""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-setup-answer-completes-after-client-drops-password-flow"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET_WORD = "Harbor-Lantern-61#quill"
WITH_PASSWORD = [
    "ALLOW_USER_PASSWORD_AUTH", "ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH",
]
WITHOUT_PASSWORD = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _totp(secret_b32: str, at: float) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1, 30-second step) for a base32 secret."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, int(at // 30).to_bytes(8, "big"), hashlib.sha1).digest()
    start = digest[-1] & 0x0F
    value = int.from_bytes(digest[start:start + 4], "big") & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _teardown(undo, *gone: str):
    """Cleanup running ``undo``; only the resource's not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _left(ctx) -> float:
    left = ctx.time_left()
    return 120.0 if left is None else left


def _password_sign_in(idp, client_id: str, user: str) -> dict:
    return idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": SECRET_WORD},
    )


def _enrol(idp, session: str) -> str:
    """Pair and verify a TOTP authenticator on an MFA_SETUP session; returns the next session."""
    paired = idp.associate_software_token(Session=session)
    secret = paired["SecretCode"]
    assert len(secret) >= 16, f"AssociateSoftwareToken returned a {len(secret)}-character secret"
    checked = idp.verify_software_token(Session=paired["Session"], UserCode=_totp(secret, time.time()))
    assert checked["Status"] == "SUCCESS", f"VerifySoftwareToken answered {checked['Status']!r}"
    return checked["Session"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An MFA_SETUP session opened by USER_PASSWORD_AUTH still completes with tokens after its app
    client stops allowing that flow, while a fresh password sign-in on the client is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfadrop-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert pool_id.startswith(f"{ctx.region}_"), f"pool id {pool_id!r} does not name the region"
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="ON",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mfadrop-app-"),
        ExplicitAuthFlows=WITH_PASSWORD,
    )["UserPoolClient"]["ClientId"]

    users = {}
    for role in ("control", "held"):
        name = ctx.unique_name(f"mfadrop-{role}-").lower()
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=SECRET_WORD,
                                    Permanent=True)
        users[role] = name

    # Positive control: while the client allows the password flow, MFA_SETUP completes with tokens.
    opened = _password_sign_in(idp, app, users["control"])
    assert opened.get("ChallengeName") == "MFA_SETUP", (
        f"the control sign-in opened {opened.get('ChallengeName')!r}, expected MFA_SETUP"
    )
    done = idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="MFA_SETUP", Session=_enrol(idp, opened["Session"]),
        ChallengeResponses={"USERNAME": users["control"]},
    )
    token = (done.get("AuthenticationResult") or {}).get("AccessToken")
    assert token, f"the control MFA_SETUP answer returned {sorted(done)!r}, no access token"
    assert idp.get_user(AccessToken=token)["Username"] == users["control"], (
        "the control token resolves to another user"
    )

    # The held user reaches the final MFA_SETUP answer, then the client drops the password flow.
    pending = _password_sign_in(idp, app, users["held"])
    assert pending.get("ChallengeName") == "MFA_SETUP", (
        f"the held sign-in opened {pending.get('ChallengeName')!r}, expected MFA_SETUP"
    )
    session = _enrol(idp, pending["Session"])
    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=app, ExplicitAuthFlows=WITHOUT_PASSWORD)
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=app)["UserPoolClient"][
        "ExplicitAuthFlows"]
    assert sorted(flows) == sorted(WITHOUT_PASSWORD), f"client flows after the update: {flows!r}"

    # A fresh password sign-in is refused once the update reaches the auth path.
    deadline = time.monotonic() + min(60.0, max(5.0, _left(ctx) - 60.0))
    fresh = None
    while True:
        try:
            _password_sign_in(idp, app, users["control"])
        except ClientError as exc:
            fresh = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError("USER_PASSWORD_AUTH was still accepted 60 s after the client dropped it")
        time.sleep(2)
    assert fresh == ("InvalidParameterException", "USER_PASSWORD_AUTH flow not enabled for this client"), (
        f"a fresh password sign-in after the drop gave {fresh!r}"
    )

    finished = idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="MFA_SETUP", Session=session,
        ChallengeResponses={"USERNAME": users["held"]},
    )
    assert "ChallengeName" not in finished, (
        f"the pending answer after the drop led to {finished.get('ChallengeName')!r}"
    )
    issued = (finished.get("AuthenticationResult") or {}).get("AccessToken")
    assert issued, f"the pending MFA_SETUP answer returned {sorted(finished)!r}, no access token"
    me = idp.get_user(AccessToken=issued)
    assert me["Username"] == users["held"], "the post-drop token resolves to another user"
    # The admin flow the client still allows now asks the enrolled user for a TOTP code.
    again = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": users["held"], "PASSWORD": SECRET_WORD},
    )
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"an admin password sign-in after the setup opened {again.get('ChallengeName')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
