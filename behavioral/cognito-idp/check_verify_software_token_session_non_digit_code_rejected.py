"""verify-software-token-session-non-digit-code-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-session-non-digit-code-rejected"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_PATTERN_REFUSAL = (
    "1 validation error detected: Value at 'userCode' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [0-9]+"
)


def _refused(call):
    """(code, message) of the error ``call`` raises; a call that is answered raises instead."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was answered instead of refused: {sorted(answer)!r}")


def _gone_ok(undo, *absent_codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _totp(secret: str, counter: int) -> str:
    """Six-digit RFC 6238 code (HMAC-SHA1) for the 30-second ``counter``."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    at = digest[-1] & 0x0F
    value = (int.from_bytes(digest[at:at + 4], "big") & 0x7FFFFFFF) % 1_000_000
    return str(value).zfill(6)


def _time_left(ctx, default: float = 60.0) -> float:
    """Seconds the check has left, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """During the MFA_SETUP sign-in challenge, VerifySoftwareToken refuses a code with a letter or
    non-ASCII digits by its [0-9]+ pattern, and the same session then enrols the genuine code.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-totpsess-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="ON",
    )
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="otp-enrolment",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    login = "carlos-salazar"
    word = f"Ts-{ctx.unique_name('')[:10]}-4w!K"
    idp.admin_create_user(UserPoolId=pool_id, Username=login, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=login, Password=word, Permanent=True)

    begun = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": login, "PASSWORD": word},
    )
    assert begun.get("ChallengeName") == "MFA_SETUP", (
        f"a required-MFA sign-in with no factor answered challenge {begun.get('ChallengeName')!r}"
    )
    paired = idp.associate_software_token(Session=begun["Session"])
    secret, session = paired["SecretCode"], paired["Session"]

    for token in ("4821a7", "٤٨٢١٠٧"):
        got = _refused(lambda t=token: idp.verify_software_token(Session=session, UserCode=t))
        assert got == ("InvalidParameterException", _PATTERN_REFUSAL), (
            f"code of {len(token)} characters ({'ascii' if token.isascii() else 'non-ascii'}) "
            f"was answered with {got!r}"
        )

    before = idp.admin_get_user(UserPoolId=pool_id, Username=login)
    assert "UserMFASettingList" not in before, (
        f"refused codes left MFA settings {before.get('UserMFASettingList')!r}"
    )

    verified = None
    for _ in range(2):
        step = int(time.time()) // 30
        try:
            verified = idp.verify_software_token(Session=session, UserCode=_totp(secret, step))
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "EnableSoftwareTokenMFAException":
                raise
            # The step may have rolled over in flight; wait for the next one and try again.
            while int(time.time()) // 30 == step and _time_left(ctx) > 5:
                time.sleep(1)
    assert verified is not None and verified["Status"] == "SUCCESS", (
        f"the genuine code on the same session gave {verified and verified.get('Status')!r}"
    )

    done = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id,
        ClientId=app,
        ChallengeName="MFA_SETUP",
        Session=verified["Session"],
        ChallengeResponses={"USERNAME": login},
    )
    assert "AccessToken" in done.get("AuthenticationResult", {}), (
        f"completing MFA_SETUP returned keys {sorted(done)!r}, no tokens"
    )
    again = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": login, "PASSWORD": word},
    )
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the next sign-in after enrolment answered challenge {again.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
