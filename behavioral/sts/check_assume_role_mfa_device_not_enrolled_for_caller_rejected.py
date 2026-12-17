"""assume-role-mfa-device-not-enrolled-for-caller-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-mfa-device-not-enrolled-for-caller-rejected"
GROUP = "mfa"
SERVICES = ["sts"]

_STEP = 30
_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _otp(seed: str, step_index: int) -> str:
    """RFC 6238 six-digit code of ``seed`` (base32) for time step ``step_index``."""
    raw = base64.b32decode(seed + "=" * (-len(seed) % 8))
    mac = hmac.new(raw, struct.pack(">Q", step_index), hashlib.sha1).digest()
    start = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[start:start + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _step_now() -> int:
    return int(time.time() // _STEP)


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""
    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_it


def _create_role(iam, name: str, trust: dict) -> str:
    """CreateRole, retried while a just-created user is not yet a valid trust principal."""
    for attempt in range(10):
        try:
            return iam.create_role(
                RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL
            )["Role"]["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicyDocument" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM propagation backoff
    raise AssertionError("unreachable")


def _deactivate(iam, user: str, serial: str):
    """Cleanup that deactivates ``serial`` for ``user``; IAM briefly answers ConcurrentModification
    right after the device validated a code, so that answer alone is retried, a bounded few times."""
    def run_it() -> None:
        for attempt in range(8):
            try:
                iam.deactivate_mfa_device(UserName=user, SerialNumber=serial)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NoSuchEntity":
                    return
                if code != "ConcurrentModification" or attempt == 7:
                    raise
                time.sleep(min(2.0 ** attempt, 10.0))  # poll-interval: cleanup backoff
    return run_it


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(got)!r}")


def _seed_text(device: dict) -> str:
    seed = device["Base32StringSeed"]
    return seed.decode() if isinstance(seed, bytes) else seed


def _assume_with_code(sts, role_arn: str, session: str, serial: str, code: str) -> dict:
    """AssumeRole with ``code``. A new trust principal can answer AccessDenied for a few seconds and
    a refused code is not spent, so that answer alone is retried with the same code, a bounded few times."""
    for attempt in range(8):
        try:
            return sts.assume_role(
                RoleArn=role_arn, RoleSessionName=session, SerialNumber=serial, TokenCode=code)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2.0 * (attempt + 1), 6.0))  # poll-interval: IAM propagation backoff
    raise AssertionError("unreachable")


def _assert_session(ctx, issued: dict, expected_arn: str) -> None:
    """The issued credentials work and resolve to ``expected_arn``."""
    creds = issued["Credentials"]
    who = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }).get_caller_identity()
    assert who["Arn"] == expected_arn == issued["AssumedRoleUser"]["Arn"], (
        f"the issued session resolved to {who['Arn'].split(':')[-1]!r}, "
        f"AssumeRole reported {issued['AssumedRoleUser']['Arn'].split(':')[-1]!r}"
    )


def _code_after(ctx, seed: str, spent_step: int) -> str:
    """The code of the step after ``spent_step``, once that step is at most one ahead of the clock as
    the first accepted code was; the wait is bounded by one TOTP step and the check's budget."""
    left = ctx.time_left()
    bound = _STEP + 15.0 if left is None else min(_STEP + 15.0, left - 30.0)
    deadline = time.monotonic() + bound
    while _step_now() < spent_step:
        assert time.monotonic() < deadline, "the budget ran out before the next TOTP step began"
        time.sleep(1.0)  # poll-interval: TOTP step boundary
    return _otp(seed, spent_step + 1)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AssumeRole with a live code from a virtual MFA device that is not enrolled for the caller is
    refused with AccessDenied, while the caller's own enrolled device and live code succeed before
    and after the refusal.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
    """
    iam = ctx.client("iam")
    account = ctx.account

    user = ctx.unique_name("sim2real-behav-mfa-u-")
    user_arn = iam.create_user(UserName=user, Tags=_LABEL)["User"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))

    role = ctx.unique_name("sim2real-behav-mfa-r-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": user_arn}, "Action": "sts:AssumeRole",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }],
    }
    role_arn = _create_role(iam, role, trust)
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    device = iam.create_virtual_mfa_device(
        VirtualMFADeviceName=ctx.unique_name("sim2real-behav-mfa-d-"), Tags=_LABEL
    )["VirtualMFADevice"]
    serial = device["SerialNumber"]
    seed = _seed_text(device)
    ctx.on_cleanup(_gone(lambda: iam.delete_virtual_mfa_device(SerialNumber=serial), "NoSuchEntity"))

    # A second device of the account, never enabled for this user, with a seed the check knows.
    loose = iam.create_virtual_mfa_device(
        VirtualMFADeviceName=ctx.unique_name("sim2real-behav-mfa-x-"), Tags=_LABEL
    )["VirtualMFADevice"]
    loose_serial = loose["SerialNumber"]
    loose_seed = _seed_text(loose)
    ctx.on_cleanup(_gone(
        lambda: iam.delete_virtual_mfa_device(SerialNumber=loose_serial), "NoSuchEntity"))

    # Enrol with the codes of the previous and the current step; the next step's code stays unspent.
    enrolled_at = _step_now()
    iam.enable_mfa_device(
        UserName=user, SerialNumber=serial,
        AuthenticationCode1=_otp(seed, enrolled_at - 1), AuthenticationCode2=_otp(seed, enrolled_at),
    )
    ctx.on_cleanup(_deactivate(iam, user, serial))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_gone(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"))
    user_sts = ctx.client("sts", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"],
    })

    # A new access key answers InvalidClientTokenId for a few seconds; GetCallerIdentity needs no grant.
    for attempt in range(10):
        try:
            assert user_sts.get_caller_identity()["Arn"] == user_arn, "the new key is not the user's"
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClientTokenId" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM propagation backoff

    spent = _otp(seed, enrolled_at + 1)
    first = _assume_with_code(user_sts, role_arn, "control-session", serial, spent)
    _assert_session(ctx, first, f"arn:aws:sts::{account}:assumed-role/{role}/control-session")

    code, message = _refusal(lambda: user_sts.assume_role(
        RoleArn=role_arn, RoleSessionName="loose-device-session",
        SerialNumber=loose_serial, TokenCode=_otp(loose_seed, _step_now())))
    assert (code, message) == ("AccessDenied", (
        "MultiFactorAuthentication failed, unable to validate MFA code.  Please verify your MFA "
        "serial number is valid and associated with this user."
    )), f"a live code from a device not enrolled for the caller was not refused as expected: {(code, message)!r}"

    # The caller's own enrolled device still works after the refusal.
    later = _assume_with_code(
        user_sts, role_arn, "after-refusal-session", serial, _code_after(ctx, seed, enrolled_at + 1))
    _assert_session(ctx, later, f"arn:aws:sts::{account}:assumed-role/{role}/after-refusal-session")

    unassigned = [
        d["SerialNumber"]
        for page in iam.get_paginator("list_virtual_mfa_devices").paginate(AssignmentStatus="Unassigned")
        for d in page["VirtualMFADevices"]
    ]
    assert loose_serial in unassigned, "the refused device is not listed as unassigned"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
