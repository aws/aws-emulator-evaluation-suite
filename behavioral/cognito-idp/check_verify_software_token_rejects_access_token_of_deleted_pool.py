"""verify-software-token-rejects-access-token-of-deleted-pool."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'verify-software-token-rejects-access-token-of-deleted-pool'
GROUP = 'mfa'
SERVICES = ['cognito-idp']

_PASSWORD = "Example-Passw0rd!"


def _totp(secret_b32: str, at: float) -> str:
    """RFC 6238 six-digit code (SHA-1, 30 s step) for the base32 secret at epoch ``at``."""
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    counter = struct.pack(">Q", int(at // 30))
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _fresh_code(secret_b32: str) -> str:
    """A code with at least 5 s left in its step, so the server sees the same step."""
    now = time.time()
    if 30 - (now % 30) < 5:
        time.sleep(30 - (now % 30) + 0.5)  # fixed-wait: waits out the tail of a TOTP step
        now = time.time()
    return _totp(secret_b32, now)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sign_in(idp, pool_id: str, client_id: str, username: str) -> str:
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    assert "AuthenticationResult" in out, f"sign-in returned a challenge, not tokens: {out!r}"
    return out["AuthenticationResult"]["AccessToken"]


# timing:real-time — ttl: 5 s https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A TOTP code that verifies for a signed-in user is refused as a missing resource once
    the user's pool is deleted, though the access token was issued by that pool.
    """
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-behav-totp-pool-")
    pool_id = idp.create_user_pool(
        PoolName=pool_name, UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-totp-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-totp-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    # Positive control: on the live pool the same call shape verifies.
    first_token = _sign_in(idp, pool_id, client_id, username)
    first_secret = idp.associate_software_token(AccessToken=first_token)["SecretCode"]
    verified = idp.verify_software_token(AccessToken=first_token,
                                         UserCode=_fresh_code(first_secret))
    assert verified.get("Status") == "SUCCESS", (
        f"a correct TOTP code on the live pool gave status {verified.get('Status')!r}"
    )

    second_token = _sign_in(idp, pool_id, client_id, username)
    second_secret = idp.associate_software_token(AccessToken=second_token)["SecretCode"]
    assert second_secret != first_secret, "re-association returned the already-verified secret"

    idp.delete_user_pool(UserPoolId=pool_id)
    code, message = _refusal(lambda: idp.describe_user_pool(UserPoolId=pool_id))
    assert (code, message) == ("ResourceNotFoundException",
                               f"User pool {pool_id} does not exist."), (
        f"the deleted pool still describes, or with another error: {(code, message)!r}"
    )

    got = _refusal(lambda: idp.verify_software_token(AccessToken=second_token,
                                                     UserCode=_fresh_code(second_secret)))
    assert got == ("ResourceNotFoundException", f"User pool {pool_id} does not exist."), (
        f"verifying with a token of the deleted pool gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
