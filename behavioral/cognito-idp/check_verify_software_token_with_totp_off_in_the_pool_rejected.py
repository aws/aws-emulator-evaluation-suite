"""verify-software-token-with-totp-off-in-the-pool-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-with-totp-off-in-the-pool-rejected"
GROUP = "user-state"
SERVICES = ["cognito-idp"]

_PASSWORD = "Jd5$kWp9-Lz3m"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _totp(secret_b32: str, at: float) -> str:
    """RFC 6238 code: HMAC-SHA1 over the 30-second step, six digits."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", int(at) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _verify_with_fresh_code(idp, access: str, secret: str) -> str:
    """Verify with a live code; a code-mismatch at a step boundary is retried once the step rolls."""
    for _ in range(2):
        step = int(time.time()) // 30
        try:
            return idp.verify_software_token(AccessToken=access, UserCode=_totp(secret, time.time()))["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EnableSoftwareTokenMFAException":
                raise
            last = exc
        while int(time.time()) // 30 == step:
            time.sleep(1)
    raise AssertionError(f"two fresh TOTP codes were refused: {last.response['Error']!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With TOTP MFA off in the pool, VerifySoftwareToken is refused with SoftwareTokenMFANotFoundException
    and registers nothing; after the pool enables TOTP, associate-then-verify succeeds.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_VerifySoftwareToken.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-off-"),
        MfaConfiguration="OFF",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="totp-app", ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    )["UserPoolClient"]["ClientId"]

    user = "reader-c"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)
    access = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH", AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD}
    )["AuthenticationResult"]["AccessToken"]

    # Positive control: the token is good for the user's own read.
    me = idp.get_user(AccessToken=access)
    assert me["Username"] == user, f"GetUser named {me['Username']!r}, expected {user!r}"

    got = _refusal(lambda: idp.verify_software_token(AccessToken=access, UserCode="123456"))
    assert got == ("SoftwareTokenMFANotFoundException", "Software Token MFA does not exist for the user."), (
        f"VerifySoftwareToken with TOTP off in the pool answered {got!r}"
    )
    associate = _refusal(lambda: idp.associate_software_token(AccessToken=access))
    assert associate == ("SoftwareTokenMFANotFoundException", "Software Token MFA has not been enabled by the userPool."), (
        f"AssociateSoftwareToken with TOTP off in the pool answered {associate!r}"
    )
    # Restore: the pool turns TOTP on; the user associates a secret and verifies a live code.
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, SoftwareTokenMfaConfiguration={"Enabled": True}, MfaConfiguration="OPTIONAL"
    )
    # Effect absent: the refused verify registered no token, so TOTP cannot be turned on for the user yet.
    unregistered = _refusal(
        lambda: idp.set_user_mfa_preference(
            AccessToken=access, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True}
        )
    )
    assert unregistered == (
        "InvalidParameterException",
        "User does not have delivery config set to turn on SOFTWARE_TOKEN_MFA",
    ), f"enabling TOTP for the user after the refused verify answered {unregistered!r}"
    secret = idp.associate_software_token(AccessToken=access)["SecretCode"]
    status = _verify_with_fresh_code(idp, access, secret)
    assert status == "SUCCESS", f"VerifySoftwareToken after enabling TOTP returned status {status!r}"

    idp.set_user_mfa_preference(AccessToken=access, SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True})
    after = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    assert after.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"after a verified token the user's MFA list is {after.get('UserMFASettingList')!r}"
    )
    assert after.get("PreferredMfaSetting") == "SOFTWARE_TOKEN_MFA", (
        f"the preferred MFA is {after.get('PreferredMfaSetting')!r}, expected SOFTWARE_TOKEN_MFA"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
