"""mfa-setup-answer-completes-after-client-drops-user-auth."""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-setup-answer-completes-after-client-drops-user-auth"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET_WORD = "Meadow-Copper-47$finch"
CHOICE_FLOWS = ["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
CLASSIC_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]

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


def _enrol(idp, session: str) -> str:
    """Pair and verify a TOTP authenticator on an MFA_SETUP session; returns the next session."""
    paired = idp.associate_software_token(Session=session)
    secret = paired["SecretCode"]
    assert len(secret) >= 16, f"AssociateSoftwareToken returned a {len(secret)}-character secret"
    checked = idp.verify_software_token(Session=paired["Session"], UserCode=_totp(secret, time.time()))
    assert checked["Status"] == "SUCCESS", f"VerifySoftwareToken answered {checked['Status']!r}"
    return checked["Session"]


def _choice_sign_in(idp, client_id: str, user: str) -> dict:
    """USER_AUTH sign-in that names PASSWORD as the preferred first factor."""
    return idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": user, "PREFERRED_CHALLENGE": "PASSWORD", "PASSWORD": SECRET_WORD},
    )


def _left(ctx) -> float:
    left = ctx.time_left()
    return 120.0 if left is None else left


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An MFA_SETUP session opened by a USER_AUTH password sign-in still completes with tokens after
    the app client drops ALLOW_USER_AUTH, while a fresh USER_AUTH sign-in there is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfauser-"),
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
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
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mfauser-app-"),
        ExplicitAuthFlows=CHOICE_FLOWS,
    )["UserPoolClient"]["ClientId"]
    assert app and app.isalnum(), f"CreateUserPoolClient returned client id {app!r}"

    def member(label: str) -> str:
        name = ctx.unique_name(f"mfauser-{label}-").lower()
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=SECRET_WORD,
                                    Permanent=True)
        return name

    held = member("held")
    pending = _choice_sign_in(idp, app, held)
    assert pending.get("ChallengeName") == "MFA_SETUP", (
        f"a USER_AUTH password sign-in on a pool requiring MFA opened {pending.get('ChallengeName')!r}"
    )
    session = _enrol(idp, pending["Session"])

    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=app, ExplicitAuthFlows=CLASSIC_FLOWS)
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=app)["UserPoolClient"][
        "ExplicitAuthFlows"]
    assert sorted(flows) == sorted(CLASSIC_FLOWS), f"client flows after the update: {flows!r}"

    # Wait until a fresh USER_AUTH sign-in is refused, so the drop has reached the auth path.
    other = member("probe")
    deadline = time.monotonic() + min(60.0, max(5.0, _left(ctx) - 60.0))
    while True:
        try:
            _choice_sign_in(idp, app, other)
        except ClientError as exc:
            fresh = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError("USER_AUTH was still accepted 60 s after the client dropped it")
        time.sleep(2)
    assert fresh == ("InvalidParameterException", "USER_AUTH flow not enabled for this client"), (
        f"a fresh USER_AUTH sign-in after the drop gave {fresh!r}"
    )

    finished = idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="MFA_SETUP", Session=session,
        ChallengeResponses={"USERNAME": held},
    )
    assert "ChallengeName" not in finished, (
        f"the pending answer after the drop led to {finished.get('ChallengeName')!r}"
    )
    issued = (finished.get("AuthenticationResult") or {}).get("AccessToken")
    assert issued, f"the pending MFA_SETUP answer returned {sorted(finished)!r}, no access token"
    assert idp.get_user(AccessToken=issued)["Username"] == held, "the token resolves to another user"
    # The flow the client still allows now asks the enrolled user for a TOTP code.
    again = idp.initiate_auth(ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
                              AuthParameters={"USERNAME": held, "PASSWORD": SECRET_WORD})
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"a password sign-in after the setup opened {again.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
