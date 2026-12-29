"""mfa-setup-answer-before-totp-verification-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-setup-answer-before-totp-verification-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET_WORD = "Granite-Willow-83!heron"
CHOICE_FLOWS = ["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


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


def _refused(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(got)!r}")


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An MFA_SETUP answer sent before any TOTP authenticator is verified is refused with
    NotAuthorizedException, enrols nothing and spends the session; a verified answer completes.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfaearly-"),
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
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mfaearly-app-"),
        ExplicitAuthFlows=CHOICE_FLOWS,
    )["UserPoolClient"]["ClientId"]
    assert app and app.isalnum(), f"CreateUserPoolClient returned client id {app!r}"

    def member(label: str) -> str:
        name = ctx.unique_name(f"mfaearly-{label}-").lower()
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=SECRET_WORD,
                                    Permanent=True)
        return name

    # Positive control: verify a TOTP authenticator first, then the answer completes.
    control = member("control")
    opened = _choice_sign_in(idp, app, control)
    assert opened.get("ChallengeName") == "MFA_SETUP", (
        f"the control sign-in opened {opened.get('ChallengeName')!r}, expected MFA_SETUP"
    )
    done = idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="MFA_SETUP", Session=_enrol(idp, opened["Session"]),
        ChallengeResponses={"USERNAME": control},
    )
    token = (done.get("AuthenticationResult") or {}).get("AccessToken")
    assert token, f"the verified MFA_SETUP answer returned {sorted(done)!r}, no access token"
    assert idp.get_user(AccessToken=token)["Username"] == control, "control token names another user"

    # The one break: answer straight from the sign-in session, with no authenticator verified.
    early = member("early")
    pending = _choice_sign_in(idp, app, early)
    assert pending.get("ChallengeName") == "MFA_SETUP", (
        f"the second sign-in opened {pending.get('ChallengeName')!r}, expected MFA_SETUP"
    )
    session = pending["Session"]
    got = _refused(lambda: idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="MFA_SETUP", Session=session,
        ChallengeResponses={"USERNAME": early},
    ))
    assert got == ("NotAuthorizedException", "Invalid session for the user."), (
        f"an MFA_SETUP answer with no verified authenticator gave {got!r}"
    )

    # Effect absent: the user is unchanged and the refused session is spent; the retry below
    # opening MFA_SETUP again shows nothing was enrolled.
    view = idp.admin_get_user(UserPoolId=pool_id, Username=early)
    assert view["UserStatus"] == "CONFIRMED", f"the refused answer moved the user to {view['UserStatus']!r}"
    spent = _refused(lambda: idp.associate_software_token(Session=session))
    assert spent == ("NotAuthorizedException", "Invalid session for the user, session can only be used once."), (
        f"reusing the refused MFA_SETUP session gave {spent!r}"
    )

    # Restore: a new sign-in, an authenticator verified, and the same answer completes.
    retry = _choice_sign_in(idp, app, early)
    assert retry.get("ChallengeName") == "MFA_SETUP", (
        f"the retry sign-in opened {retry.get('ChallengeName')!r}, expected MFA_SETUP"
    )
    finished = idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="MFA_SETUP", Session=_enrol(idp, retry["Session"]),
        ChallengeResponses={"USERNAME": early},
    )
    issued = (finished.get("AuthenticationResult") or {}).get("AccessToken")
    assert issued, f"the restored MFA_SETUP answer returned {sorted(finished)!r}, no access token"
    assert idp.get_user(AccessToken=issued)["Username"] == early, "the token resolves to another user"
    # The enrolled user's next sign-in asks for a TOTP code instead of a setup.
    after = _choice_sign_in(idp, app, early)
    assert after.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"a sign-in after the setup opened {after.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
