"""admin-delete-software-token-refuses-username-past-length-bound."""
from __future__ import annotations

import base64
import hmac
import secrets
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-delete-software-token-refuses-username-past-length-bound"
GROUP = "parameter-validation"
SERVICES = ["cognito-idp"]

_USERNAME_MAX = 128
_TOO_LONG = (
    "InvalidParameterException",
    "1 validation error detected: Value at 'username' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_USERNAME_MAX}",
)
_NO_FACTOR = (
    "ResourceNotFoundException",
    "Software token MFA has not been configured for this user.",
)


def _refusal(call) -> tuple[str, str, int]:
    """Code, message and HTTP status of the refusal ``call`` must raise; success is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _one_time_code(secret: str, counter: int) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1, 30 s step) for ``counter``."""
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), "sha1").digest()
    start = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[start:start + 4])[0] & 0x7FFFFFFF
    return str(value % 1_000_000).zfill(6)


def _factors(cog, pool_id: str, username: str) -> list[str]:
    return cog.admin_get_user_auth_factors(UserPoolId=pool_id, Username=username)[
        "ConfiguredUserAuthFactors"
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminDeleteSoftwareToken refuses a username one past 128 characters with
    InvalidParameterException and leaves the 128-character user's TOTP factor in place;
    the same call with the 128-character name then removes it.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminDeleteSoftwareToken.html
    """
    cog = ctx.client("cognito-idp")

    pool_id = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-totp-bound-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]

    def _drop_pool(pid=pool_id) -> None:
        try:
            cog.delete_user_pool(UserPoolId=pid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_pool)
    assert pool_id.startswith(f"{ctx.region}_") and pool_id[len(ctx.region) + 1:].isalnum(), (
        f"user pool id has an unexpected shape: {pool_id!r}"
    )

    app_id = cog.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="totp-bound-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    cog.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )

    stem = ctx.unique_name("member-")
    username = stem + "q" * (_USERNAME_MAX - len(stem))
    assert len(username) == _USERNAME_MAX, f"username is {len(username)} characters, not 128"
    password = f"Tq7!{secrets.token_hex(10)}"
    cog.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    cog.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    signed_in = cog.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    access_token = signed_in["AuthenticationResult"]["AccessToken"]
    secret = cog.associate_software_token(AccessToken=access_token)["SecretCode"]

    # Codes from the neighbouring 30 s steps cover a step boundary crossed mid-request.
    now = int(time.time() // 30)
    status = None
    for counter in (now, now - 1, now + 1):
        try:
            status = cog.verify_software_token(
                AccessToken=access_token, UserCode=_one_time_code(secret, counter)
            )["Status"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CodeMismatchException":
                raise
    assert status == "SUCCESS", f"VerifySoftwareToken status was {status!r}, expected 'SUCCESS'"

    before = _factors(cog, pool_id, username)
    assert "SOFTWARE_TOKEN" in before, f"enrolled user lists factors {before!r}, no SOFTWARE_TOKEN"

    over = username + "q"
    code, message, http_status = _refusal(
        lambda: cog.admin_delete_software_token(UserPoolId=pool_id, Username=over)
    )
    assert (code, message) == _TOO_LONG, f"129-character username gave {(code, message)!r}"
    assert http_status == 400, f"129-character username answered HTTP {http_status!r}, not 400"

    kept = _factors(cog, pool_id, username)
    assert "SOFTWARE_TOKEN" in kept, (
        f"after the refused call the 128-character user lists {kept!r}; the factor was removed"
    )

    cog.admin_delete_software_token(UserPoolId=pool_id, Username=username)
    after = _factors(cog, pool_id, username)
    assert "SOFTWARE_TOKEN" not in after, (
        f"after AdminDeleteSoftwareToken with the 128-character name the user lists {after!r}"
    )

    again = _refusal(lambda: cog.admin_delete_software_token(UserPoolId=pool_id, Username=username))
    assert again == (*_NO_FACTOR, 400), f"second delete of the removed factor gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
