"""verify-software-token-token-of-reregistered-unconfirmed-user-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-token-of-reregistered-unconfirmed-user-rejected"
GROUP = "software-token-mfa"
SERVICES = ["cognito-idp"]

_UNCONFIRMED = ("UserNotConfirmedException", "User is not confirmed.")


def _totp(secret_b32: str) -> str:
    """The current RFC 6238 code (SHA-1, 30 s step, 6 digits) for a base32 secret."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _refused(fn):
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An access token minted before its username was deleted and signed up again cannot verify a
    TOTP for the new UNCONFIRMED user; once that user is confirmed, its own token verifies one.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_VerifySoftwareToken.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-totp-pool-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, SoftwareTokenMfaConfiguration={"Enabled": True}, MfaConfiguration="OPTIONAL",
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-totp-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-behav-totp-user-")
    secret = "Tp-" + secrets.token_hex(12) + "!R8"

    def enrol_and_sign_in() -> str:
        idp.sign_up(ClientId=app, Username=user, Password=secret)
        idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=user)
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH", AuthParameters={"USERNAME": user, "PASSWORD": secret},
        )["AuthenticationResult"]["AccessToken"]

    def mfa_state() -> tuple:
        got = idp.admin_get_user(UserPoolId=pool_id, Username=user)
        return got["UserStatus"], sorted(got.get("UserMFASettingList") or [])

    early = enrol_and_sign_in()
    seed = idp.associate_software_token(AccessToken=early)["SecretCode"]
    verified = idp.verify_software_token(AccessToken=early, UserCode=_totp(seed), FriendlyDeviceName="first-app")
    assert verified.get("Status") == "SUCCESS", f"the confirmed user's own TOTP verification gave {verified!r}"

    idp.admin_delete_user(UserPoolId=pool_id, Username=user)
    idp.sign_up(ClientId=app, Username=user, Password=secret)
    got = _refused(lambda: idp.verify_software_token(AccessToken=early, UserCode=_totp(seed)))
    assert got == _UNCONFIRMED, f"VerifySoftwareToken with the pre-delete token answered {got!r}"
    state = mfa_state()
    assert state == ("UNCONFIRMED", []), f"after the refusal the re-registered user reads {state!r}"

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=user)
    fresh = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH", AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]["AccessToken"]
    seed = idp.associate_software_token(AccessToken=fresh)["SecretCode"]
    verified = idp.verify_software_token(AccessToken=fresh, UserCode=_totp(seed))
    assert verified.get("Status") == "SUCCESS", f"the confirmed user's fresh TOTP verification gave {verified!r}"
    idp.set_user_mfa_preference(AccessToken=fresh, SoftwareTokenMfaSettings={"Enabled": True})
    state = mfa_state()
    assert state == ("CONFIRMED", ["SOFTWARE_TOKEN_MFA"]), f"after verifying and enabling TOTP the user reads {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
