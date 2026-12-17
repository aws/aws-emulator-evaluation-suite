"""mfa-gated-deactivate-mfa-device-rejected-without-an-mfa-session."""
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

CHECK = "mfa-gated-deactivate-mfa-device-rejected-without-an-mfa-session"
GROUP = "get-session-token"
SERVICES = ["sts"]

_STEP_S = 30
_KEY_ID = re.compile(r"AKIA[A-Z0-9]{16}")
_AUTH_ID = re.compile(r"[a-z0-9]{16,64}")
_CONSOLE = re.compile(r"https://([a-z0-9-]+\.)?console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _totp(seed: bytes, step: int) -> str:
    """The RFC 6238 six-digit code of ``step`` for a base32 ``seed``."""
    key = base64.b32decode(seed)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _step() -> int:
    return int(time.time()) // _STEP_S


def _until_step_after(ctx, step: int) -> int:
    """Poll until a TOTP step later than ``step`` begins, within the run's budget; codes are single-use."""
    while _step() <= step:
        if (ctx.time_left() or 900.0) < 5:
            raise RuntimeError(f"the run's budget ended before TOTP step {step + 1} began")
        time.sleep(1.0)
    return _step()


def _retry_new_key(fn):
    """Call ``fn`` while a freshly created access key is not yet recognised (bounded)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidClientTokenId", "AccessDenied") or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _while_token_busy(fn):
    """Call ``fn`` while IAM still holds another change of the device's token (bounded)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentModification" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under a policy allowing DeactivateMFADevice only with MFA present, the user's long-term keys
    are refused and the device stays enabled; credentials from GetSessionToken with an MFA code
    deactivate it."""
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-mfagate-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    assert user_arn == f"arn:aws:iam::{ctx.account}:user/{user}", f"unexpected user ARN shape {user_arn!r}"

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iam:ListMFADevices", "Resource": user_arn},
            {
                "Effect": "Allow",
                "Action": "iam:DeactivateMFADevice",
                "Resource": user_arn,
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            },
        ],
    }
    iam.put_user_policy(UserName=user, PolicyName="mfa-gated", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_user_policy(UserName=user, PolicyName="mfa-gated"), "NoSuchEntity")
    )

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    assert _KEY_ID.fullmatch(key_id), f"unexpected access key id shape ({len(key_id)} chars)"
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity")
    )
    long_term = {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}

    device_name = ctx.unique_name("sim2real-mfagate-dev-")
    device = iam.create_virtual_mfa_device(
        VirtualMFADeviceName=device_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["VirtualMFADevice"]
    serial = device["SerialNumber"]
    seed = device["Base32StringSeed"]
    assert serial == f"arn:aws:iam::{ctx.account}:mfa/{device_name}", (
        f"unexpected MFA device serial shape {serial!r}"
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_virtual_mfa_device(SerialNumber=serial), "NoSuchEntity")
    )

    enabled_at = _step()
    iam.enable_mfa_device(
        UserName=user,
        SerialNumber=serial,
        AuthenticationCode1=_totp(seed, enabled_at),
        AuthenticationCode2=_totp(seed, enabled_at + 1),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _while_token_busy(
                lambda: iam.deactivate_mfa_device(UserName=user, SerialNumber=serial)
            ),
            "NoSuchEntity",
        )
    )

    user_iam = ctx.client("iam", creds=long_term)
    # The unconditioned List grant proves the key and the policy are live before the refusal.
    listed = _retry_new_key(lambda: user_iam.list_mfa_devices(UserName=user))["MFADevices"]
    assert [d["SerialNumber"] for d in listed] == [serial], (
        f"expected the user to list exactly its one enabled device, got {len(listed)} device(s)"
    )

    refused = _refusal(lambda: user_iam.deactivate_mfa_device(UserName=user, SerialNumber=serial))
    # The message varies in two places: the console link AWS serves and the per-request
    # authorization id. Both are read back from the message, shape-checked, and rebuilt into it.
    found = re.search(r" Go to (?P<console>\S+)#/authorization-details/(?P<id>\S+) for ", refused[1])
    assert found is not None, f"expected the refusal to link its authorization details, got {refused!r}"
    console, auth_id = found["console"], found["id"]
    assert _CONSOLE.fullmatch(console), f"unexpected IAM console link shape {console!r}"
    assert _AUTH_ID.fullmatch(auth_id), f"unexpected authorization id shape ({len(auth_id)} chars)"
    assert refused == (
        "AccessDenied",
        f"User: {user_arn} is not authorized to perform: iam:DeactivateMFADevice on resource: "
        f"user {user} because no identity-based policy allows the iam:DeactivateMFADevice action. "
        f"Go to {console}#/authorization-details/{auth_id} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}",
    ), f"expected long-term keys to be refused DeactivateMFADevice, got {refused!r}"
    still = iam.list_mfa_devices(UserName=user)["MFADevices"]
    assert [d["SerialNumber"] for d in still] == [serial], (
        f"expected the refused deactivation to leave the device enabled, found {len(still)} device(s)"
    )

    user_sts = ctx.client("sts", creds=long_term)
    step = enabled_at + 1
    session = None
    for _ in range(3):
        step = _until_step_after(ctx, step)
        try:
            session = user_sts.get_session_token(
                SerialNumber=serial, TokenCode=_totp(seed, step), DurationSeconds=900
            )["Credentials"]
            break
        except ClientError as exc:
            # A code is refused when its step was already spent or the clocks straddle a step.
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
    assert session is not None, "GetSessionToken refused a fresh MFA code in three consecutive steps"

    mfa_iam = ctx.client(
        "iam",
        creds={
            "aws_access_key_id": session["AccessKeyId"],
            "aws_secret_access_key": session["SecretAccessKey"],
            "aws_session_token": session["SessionToken"],
        },
    )
    _while_token_busy(lambda: mfa_iam.deactivate_mfa_device(UserName=user, SerialNumber=serial))

    after = iam.list_mfa_devices(UserName=user)["MFADevices"]
    assert after == [], f"expected no MFA device on the user after deactivation, found {len(after)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
