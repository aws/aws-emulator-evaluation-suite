"""verify-software-token-non-numeric-user-code-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-non-numeric-user-code-rejected"
GROUP = "mfa"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted; response keys {sorted(out)!r}")


def _drop_pool(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _one_time_code(secret_b32: str, step: int) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1, 30 s steps) for time step ``step``."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    start = mac[-1] & 0x0F
    number = (int.from_bytes(mac[start:start + 4], "big") & 0x7FFFFFFF) % 1_000_000
    return f"{number:06d}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """VerifySoftwareToken refuses a six-character code holding a letter as malformed and a
    wrong numeric code as a mismatch, enrolling nothing, then enrols the code the secret yields.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totp-verify"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="authenticator-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = "paulo-santos"
    secret_word = f"Pw-{ctx.unique_name('v')[-12:]}-Xk4!"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=member, Password=secret_word, Permanent=True
    )
    access = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret_word},
    )["AuthenticationResult"]["AccessToken"]
    seed = idp.associate_software_token(AccessToken=access)["SecretCode"]

    lettered = _refusal(lambda: idp.verify_software_token(AccessToken=access, UserCode="12345a"))
    assert lettered == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'userCode' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [0-9]+",
    ), f"the code '12345a' was refused with {lettered!r}"

    # A numeric code that no step around now produces: the legal-shaped neighbour.
    now_step = int(time.time()) // 30
    live = {_one_time_code(seed, s) for s in range(now_step - 2, now_step + 3)}
    wrong = next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in live)
    mismatch = _refusal(lambda: idp.verify_software_token(AccessToken=access, UserCode=wrong))
    assert mismatch == (
        "EnableSoftwareTokenMFAException",
        "Code mismatch",
    ), f"a wrong numeric code was refused with {mismatch!r}"

    unenrolled = idp.admin_get_user(UserPoolId=pool_id, Username=member)
    assert "UserMFASettingList" not in unenrolled, (
        f"refused codes enrolled MFA: {unenrolled.get('UserMFASettingList')!r}"
    )

    status = None
    for _ in range(2):
        step = int(time.time()) // 30
        try:
            status = idp.verify_software_token(
                AccessToken=access, UserCode=_one_time_code(seed, step)
            )["Status"]
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "EnableSoftwareTokenMFAException":
                raise
            # The code may have crossed its 30 s step in flight; retry with the next step's code.
            while int(time.time()) // 30 == step:
                time.sleep(1)
    assert status == "SUCCESS", f"the computed code was answered with status {status!r}"

    idp.admin_set_user_mfa_preference(
        UserPoolId=pool_id,
        Username=member,
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )
    enrolled = idp.admin_get_user(UserPoolId=pool_id, Username=member)
    assert enrolled.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"after a verified code the user's MFA list is {enrolled.get('UserMFASettingList')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
