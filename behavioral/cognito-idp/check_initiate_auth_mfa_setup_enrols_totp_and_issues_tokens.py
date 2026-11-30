"""initiate-auth-mfa-setup-enrols-totp-and-issues-tokens."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-mfa-setup-enrols-totp-and-issues-tokens"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]


def _otp(seed_b32: str, step: int) -> str:
    """RFC 6238 six-digit SHA-1 code of 30-second ``step``."""
    key = base64.b32decode(seed_b32 + "=" * (-len(seed_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    cut = mac[-1] & 0x0F
    value = (struct.unpack(">I", mac[cut:cut + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def _drop(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException",
                                                     "UserNotFoundException"):
                raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With TOTP MFA required, a public InitiateAuth for a user with no factor answers MFA_SETUP; the
    challenge session enrols a verified TOTP seed, RespondToAuthChallenge MFA_SETUP issues working
    tokens, and the next sign-in asks for SOFTWARE_TOKEN_MFA instead of setup."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfasetup-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id)))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="ON",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="public-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)))

    user = ctx.unique_name("enrol-")
    password = ctx.unique_name("Mf-") + "Qq7#"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user)))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=password, Permanent=True)

    def sign_in():
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )

    first = sign_in()
    assert first.get("ChallengeName") == "MFA_SETUP", (
        f"a required-MFA sign-in with no factor answered {first.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in first, "tokens were issued before MFA was set up"

    assoc = idp.associate_software_token(Session=first["Session"])
    seed = assoc["SecretCode"]
    step = int(time.time()) // 30
    verified = None
    for attempt in range(2):
        try:
            verified = idp.verify_software_token(
                Session=assoc["Session"], UserCode=_otp(seed, step), FriendlyDeviceName="phone")
            break
        except ClientError as exc:
            # a code drawn at the edge of its 30-second step: retry once with the next step
            if exc.response["Error"]["Code"] != "CodeMismatchException" or attempt:
                raise
            while int(time.time()) // 30 == step:
                time.sleep(1)
            step = int(time.time()) // 30
    assert verified is not None and verified["Status"] == "SUCCESS", (
        f"VerifySoftwareToken did not accept the seed's own code: {verified!r}"
    )

    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="MFA_SETUP", Session=verified["Session"],
        ChallengeResponses={"USERNAME": user},
    )
    tokens = done.get("AuthenticationResult") or {}
    assert {"AccessToken", "IdToken", "RefreshToken"} <= set(tokens), (
        f"completing MFA_SETUP returned {sorted(done)!r} rather than all three tokens"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == user, f"the issued access token names {me['Username']!r}"

    again = sign_in()
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the next sign-in answered {again.get('ChallengeName')!r}, not the enrolled TOTP challenge"
    )
    assert "AuthenticationResult" not in again, "the next sign-in skipped the TOTP challenge"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
