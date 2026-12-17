"""get-session-token-mfa-context-satisfies-mfa-conditioned-policy."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-token-mfa-context-satisfies-mfa-conditioned-policy"
GROUP = "mfa"
SERVICES = ["sts"]

_STEP_S = 30
# A just-created access key is refused until it propagates; these codes mean "not yet".
_KEY_NOT_READY = ("InvalidClientTokenId", "SignatureDoesNotMatch", "AccessDenied")


def _totp(seed_b32: str, step: int) -> str:
    """The RFC 6238 six-digit code of time step ``step`` for a base32 seed."""
    key = base64.b32decode(seed_b32 + "=" * (-len(seed_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _await_step(step: int, ctx) -> None:
    """Return once the wall clock is inside TOTP step ``step``."""
    deadline = time.monotonic() + min(4 * _STEP_S, max((ctx.time_left() or 900.0) - 30, 1))
    # fixed-wait: a TOTP code is accepted only during its own 30 s step, and a spent one is refused.
    while int(time.time()) // _STEP_S < step:
        if time.monotonic() > deadline:
            raise AssertionError(f"TOTP step {step} never arrived before the check's deadline")
        time.sleep(1)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _until_key_works(fn):
    """``fn()`` once a new access key is accepted; ten bounded attempts with backoff."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _KEY_NOT_READY or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(creds: dict) -> dict:
    return {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        **({"aws_session_token": creds["SessionToken"]} if "SessionToken" in creds else {}),
    }


def _denial(core: str, message: str) -> str:
    """The AccessDenied text ``core`` plus its per-request details suffix, whose console link
    must name the same authorization id the message ends with."""
    auth_id = message.rsplit(" ", 1)[-1]
    found = re.search(r"\. Go to (\S+) for complete details", message)
    link = found.group(1) if found else "<no details link>"
    assert link.endswith(f"/authorization-details/{auth_id}"), (
        f"the denial's details link does not name its authorization id: {message!r}"
    )
    return (
        f"{core}. Go to {link} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
    )


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSessionToken given an enabled MFA device's SerialNumber and TokenCode returns a session
    carrying MFA context: it passes an aws:MultiFactorAuthPresent allow that the user's own
    access key fails, so MFA-protected API access depends on the code being supplied.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getsessiontoken.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_configure-api-require.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-gst-mfa-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    user_arn = f"arn:aws:iam::{ctx.account}:user/{user}"

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "iam:GetUser",
            "Resource": user_arn,
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }],
    }
    iam.put_user_policy(UserName=user, PolicyName="mfa-gated-read", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="mfa-gated-read"), "NoSuchEntity"))

    device = iam.create_virtual_mfa_device(
        VirtualMFADeviceName=user, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["VirtualMFADevice"]
    serial = device["SerialNumber"]
    seed = device["Base32StringSeed"]
    seed = seed.decode() if isinstance(seed, bytes) else seed
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_virtual_mfa_device(SerialNumber=serial), "NoSuchEntity"))

    step = int(time.time()) // _STEP_S
    iam.enable_mfa_device(
        UserName=user, SerialNumber=serial,
        AuthenticationCode1=_totp(seed, step), AuthenticationCode2=_totp(seed, step + 1),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.deactivate_mfa_device(UserName=user, SerialNumber=serial), "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["AccessKeyId"]: iam.delete_access_key(UserName=user, AccessKeyId=kid),
        "NoSuchEntity"))
    long_term = _keys(key)
    user_sts = ctx.client("sts", creds=long_term)
    ident = _until_key_works(user_sts.get_caller_identity)
    assert ident["Arn"] == user_arn, f"the new key resolved to {ident['Arn']!r}, not the user"

    # The user's own key carries no MFA context, so the MFA-conditioned allow does not match.
    user_iam = ctx.client("iam", creds=long_term)
    for _ in range(10):
        code, message = _refusal(lambda: user_iam.get_user(UserName=user))
        if code != "InvalidClientTokenId":
            break
        time.sleep(2)
    expected = _denial(
        f"User: {user_arn} is not authorized to perform: iam:GetUser on resource: user {user} "
        "because no identity-based policy allows the iam:GetUser action", message,
    )
    assert (code, message) == ("AccessDenied", expected), (
        f"GetUser with the long-term key gave {code!r}: {message!r}"
    )

    # Codes used to enable the device are spent; the session asks with a later step's code.
    _await_step(step + 2, ctx)
    mfa_creds = None
    for _ in range(3):
        now_step = int(time.time()) // _STEP_S
        try:
            mfa_creds = user_sts.get_session_token(
                DurationSeconds=900, SerialNumber=serial, TokenCode=_totp(seed, now_step)
            )["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            # A code that crossed a step boundary in flight is retried with the next step's code.
            _await_step(now_step + 1, ctx)
    assert mfa_creds is not None, "GetSessionToken with a current MFA code was refused three times"
    assert mfa_creds["AccessKeyId"] != key["AccessKeyId"], "GetSessionToken echoed the long-term key"

    session = _keys(mfa_creds)
    got = _until_key_works(lambda: ctx.client("iam", creds=session).get_user(UserName=user))["User"]
    assert (got["UserName"], got["Arn"]) == (user, user_arn), (
        f"the MFA session read user {got.get('UserName')!r} / {got.get('Arn')!r}"
    )
    who = ctx.client("sts", creds=session).get_caller_identity()
    assert who["Arn"] == user_arn and who["Account"] == ctx.account, (
        f"the MFA session resolved to {who['Arn']!r} in account shape {len(who['Account'])} digits"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
