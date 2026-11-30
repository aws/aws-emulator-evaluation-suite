"""verify-software-token-for-reregistered-unconfirmed-user-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-software-token-for-reregistered-unconfirmed-user-rejected"
GROUP = "software-token-mfa"
SERVICES = ["cognito-idp"]

_STEP_S = 30


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _totp(secret_b32: str) -> str:
    """RFC 6238 six-digit code for the current 30-second step of ``secret_b32``."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(time.time()) // _STEP_S), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _wait_for_step_after(step: int) -> None:
    """Poll the clock until the TOTP step after ``step`` has begun."""
    for _ in range(_STEP_S + 2):
        if int(time.time()) // _STEP_S > step:
            return
        time.sleep(1)
    raise AssertionError(f"the clock did not leave TOTP step {step}")


def _verify_with_retry(cip, token: str, secret_b32: str) -> dict:
    """VerifySoftwareToken once, and once more in the next step if the first code went stale."""
    step = int(time.time()) // _STEP_S
    try:
        return cip.verify_software_token(AccessToken=token, UserCode=_totp(secret_b32))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EnableSoftwareTokenMFAException":
            raise
    _wait_for_step_after(step)
    return cip.verify_software_token(AccessToken=token, UserCode=_totp(secret_b32))


def _sign_in(cip, pool_id: str, client_id: str, username: str, password: str) -> str:
    resp = cip.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    return resp["AuthenticationResult"]["AccessToken"]


def _add_user(ctx, cip, pool_id: str, username: str, password: str) -> None:
    cip.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: cip.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    cip.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A token minted before its username was deleted and signed up again, unconfirmed, cannot
    finish software-token enrolment: VerifySoftwareToken answers UserNotConfirmedException and the
    new user has no software token to prefer, while a confirmed user's token enrols and is preferred.
    """
    cip = ctx.client("cognito-idp")
    password = "Vs1-" + secrets.token_urlsafe(18)

    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-totp-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: cip.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    cip.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )
    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="enrolment-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cip.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    _add_user(ctx, cip, pool_id, "steady-user", password)
    _add_user(ctx, cip, pool_id, "reused-name", password)
    steady_token = _sign_in(cip, pool_id, client_id, "steady-user", password)
    reused_token = _sign_in(cip, pool_id, client_id, "reused-name", password)
    steady_secret = cip.associate_software_token(AccessToken=steady_token)["SecretCode"]
    reused_secret = cip.associate_software_token(AccessToken=reused_token)["SecretCode"]
    old_attrs = cip.get_user(AccessToken=reused_token)["UserAttributes"]
    old_sub = {a["Name"]: a["Value"] for a in old_attrs}["sub"]

    cip.admin_delete_user(UserPoolId=pool_id, Username="reused-name")
    signed_up = cip.sign_up(ClientId=client_id, Username="reused-name", Password=password)
    assert signed_up["UserConfirmed"] is False, (
        f"sign-up without confirmation reported UserConfirmed={signed_up['UserConfirmed']!r}"
    )
    assert signed_up["UserSub"] != old_sub, "the re-registered user reused the deleted user's sub"

    got = _refusal(
        lambda: cip.verify_software_token(AccessToken=reused_token, UserCode=_totp(reused_secret))
    )
    want = ("UserNotConfirmedException", "User is not confirmed.", 400)
    assert got == want, f"VerifySoftwareToken with the old token answered {got!r}, want {want!r}"

    fresh = cip.admin_get_user(UserPoolId=pool_id, Username="reused-name")
    assert fresh["UserStatus"] == "UNCONFIRMED", f"re-registered status is {fresh['UserStatus']!r}"
    got = _refusal(
        lambda: cip.admin_set_user_mfa_preference(
            UserPoolId=pool_id,
            Username="reused-name",
            SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
        )
    )
    want = (
        "InvalidParameterException",
        "User does not have delivery config set to turn on SOFTWARE_TOKEN_MFA",
        400,
    )
    assert got == want, (
        f"preferring software-token MFA for the re-registered user answered {got!r}, want {want!r}"
    )

    verified = _verify_with_retry(cip, steady_token, steady_secret)
    assert verified["Status"] == "SUCCESS", f"confirmed user's enrolment status {verified['Status']!r}"
    cip.admin_set_user_mfa_preference(
        UserPoolId=pool_id,
        Username="steady-user",
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )
    steady = cip.admin_get_user(UserPoolId=pool_id, Username="steady-user")
    assert steady.get("UserMFASettingList") == ["SOFTWARE_TOKEN_MFA"], (
        f"the confirmed user's MFA settings are {steady.get('UserMFASettingList')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
