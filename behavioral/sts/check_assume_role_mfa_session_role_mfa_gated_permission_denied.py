"""assume-role-mfa-session-role-mfa-gated-permission-denied."""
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

CHECK = "assume-role-mfa-session-role-mfa-gated-permission-denied"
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


# An IAM denial ends with a pointer to its per-request authorization details: a console link
# and the same id again. Only the id and the console Region are read back from it.
_POINTER = re.compile(
    r"\. Go to https://[a-z0-9-]+\.console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+"
    r"#/authorization-details/(\w+) for complete details, or call the GetRequestAuthorizationDetails"
    r" API with the following authorization id: (\w+)\Z"
)


def _denial(head: str, message: str) -> str:
    """The full denial text expected for ``head``: ``head`` plus the pointer ``message`` ends with."""
    tail = _POINTER.search(message)
    if tail is None or tail.group(1) != tail.group(2):
        return head + ". Go to <authorization details pointer naming one id twice>"
    return head + tail.group(0)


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


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AssumeRole with SerialNumber and a live TokenCode satisfies a trust policy requiring MFA, but
    the role session it returns carries no MFA context: the role's own MFA-gated permission is denied.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_configure-api-require.html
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
    # One document: the ungated statement proves the document is in force for the session.
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iam:GetRolePolicy", "Resource": role_arn},
            {
                "Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn,
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="mfa-split", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="mfa-split"), "NoSuchEntity"))

    device = iam.create_virtual_mfa_device(
        VirtualMFADeviceName=ctx.unique_name("sim2real-behav-mfa-d-"), Tags=_LABEL
    )["VirtualMFADevice"]
    serial = device["SerialNumber"]
    seed = device["Base32StringSeed"]
    seed = seed.decode() if isinstance(seed, bytes) else seed
    ctx.on_cleanup(_gone(lambda: iam.delete_virtual_mfa_device(SerialNumber=serial), "NoSuchEntity"))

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

    def as_session(creds, service):
        return ctx.client(service, creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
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

    code, message = _refusal(
        lambda: user_sts.assume_role(RoleArn=role_arn, RoleSessionName="no-mfa-session"))
    head = f"User: {user_arn} is not authorized to perform: sts:AssumeRole on resource: {role_arn}"
    assert (code, message) == ("AccessDenied", _denial(head, message)), (
        f"AssumeRole without MFA on a trust policy requiring MFA was not refused: {(code, message)!r}"
    )

    with_mfa = None
    code_now = _otp(seed, enrolled_at + 1)
    for attempt in range(8):
        try:
            with_mfa = user_sts.assume_role(
                RoleArn=role_arn, RoleSessionName="mfa-session", SerialNumber=serial, TokenCode=code_now)
            break
        except ClientError as exc:
            # A trust policy naming a new user can lag; a refused code is not spent.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2.0 * (attempt + 1), 6.0))  # poll-interval: IAM propagation backoff
    session_arn = f"arn:aws:sts::{account}:assumed-role/{role}/mfa-session"
    who = as_session(with_mfa["Credentials"], "sts").get_caller_identity()
    assert who["Arn"] == session_arn, (
        f"the MFA AssumeRole session resolved to another principal: {who['Arn'].split(':')[-1]!r}"
    )

    mfa_iam = as_session(with_mfa["Credentials"], "iam")
    held = None
    for attempt in range(10):
        try:
            held = mfa_iam.get_role_policy(RoleName=role, PolicyName="mfa-split")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM propagation backoff
    assert held["PolicyName"] == "mfa-split", f"GetRolePolicy returned {held['PolicyName']!r}"

    code, message = _refusal(lambda: mfa_iam.get_role(RoleName=role))
    head = (
        f"User: {session_arn} is not authorized to perform: iam:GetRole on resource: "
        f"role {role} because no identity-based policy allows the iam:GetRole action"
    )
    assert (code, message) == ("AccessDenied", _denial(head, message)), (
        f"the MFA-gated GetRole from an AssumeRole MFA session was not refused as expected: "
        f"{(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
