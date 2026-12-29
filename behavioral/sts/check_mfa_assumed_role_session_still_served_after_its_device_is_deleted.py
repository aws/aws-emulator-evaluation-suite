"""mfa-assumed-role-session-still-served-after-its-device-is-deleted."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-assumed-role-session-still-served-after-its-device-is-deleted"
GROUP = "mfa"
SERVICES = ["sts"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_PERIOD = 30
# AWS may append a per-request pointer to the denial's authorization details after this marker.
_POINTER = ". Go to https://"


def _totp(seed_b32: str, counter: int) -> str:
    """The RFC 6238 six-digit code of a base32 seed at time-step ``counter``."""
    key = base64.b32decode(seed_b32 + "=" * (-len(seed_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return str(code).zfill(6)


def _counter() -> int:
    return int(time.time()) // _PERIOD


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, str]:
    """(code, decision text) of the refusal ``fn`` raises, without the authorization pointer.

    A success raises instead, naming what came back.
    """
    try:
        result = fn()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        head, sep, tail = message.partition(_POINTER)
        if sep:
            assert "GetRequestAuthorizationDetails" in tail, (
                f"the text after the decision is not an authorization pointer: {tail!r}"
            )
        return code, head.rstrip(".")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _granted(fn, what: str, *codes: str):
    """Call ``fn``, retrying the named codes while new IAM state propagates (10 tries, backoff)."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{what}: {exc.response['Error']!r}") from exc
        time.sleep(min(1.5 * (attempt + 1), 8.0))  # poll-interval: IAM propagation backoff
    raise AssertionError("unreachable")


def _drop_user(iam, name: str) -> None:
    for pol in iam.list_user_policies(UserName=name)["PolicyNames"]:
        iam.delete_user_policy(UserName=name, PolicyName=pol)
    iam.delete_user(UserName=name)


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _remove_device(iam, user: str, serial: str) -> None:
    """Deactivate the device from ``user`` where it is still enabled, then delete it."""
    enabled = iam.list_mfa_devices(UserName=user)["MFADevices"]
    if any(d["SerialNumber"] == serial for d in enabled):
        iam.deactivate_mfa_device(UserName=user, SerialNumber=serial)
    iam.delete_virtual_mfa_device(SerialNumber=serial)


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """MFA decides only whether a role can be assumed: a session assumed with a device's code keeps
    serving the role's permissions after the device is deactivated and deleted, while a new
    AssumeRole without MFA stays AccessDenied by the trust policy's MFA condition.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_configure-api-require.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-mfau-")
    role = ctx.unique_name("sim2real-mfar-")
    device = ctx.unique_name("sim2real-mfad-")

    created = iam.create_user(UserName=user, Tags=_MARK)["User"]
    ctx.on_cleanup(_teardown(lambda: _drop_user(iam, user), "NoSuchEntity"))
    # Every ARN is built in the partition of the user ARN AWS returned.
    partition = created["Arn"].split(":")[1]
    user_arn = f"arn:{partition}:iam::{ctx.account}:user/{user}"
    assert created["Arn"] == user_arn, f"CreateUser answered an ARN of shape {created['Arn']!r}"
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    iam.put_user_policy(UserName=user, PolicyName="assume", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": role_arn}],
    }))

    made = iam.create_virtual_mfa_device(VirtualMFADeviceName=device, Tags=_MARK)
    serial = made["VirtualMFADevice"]["SerialNumber"]
    ctx.on_cleanup(_teardown(lambda: _remove_device(iam, user, serial), "NoSuchEntity"))
    assert serial == f"arn:{partition}:iam::{ctx.account}:mfa/{device}", (
        f"CreateVirtualMFADevice answered a serial number of shape {serial!r}"
    )
    seed = made["VirtualMFADevice"]["Base32StringSeed"].decode("ascii")

    # Enrol with the previous and current step's codes; later steps stay unspent. A code read
    # across a step boundary is retried once with the next step's codes.
    for attempt in range(2):
        enrolled = _counter()
        try:
            iam.enable_mfa_device(
                UserName=user, SerialNumber=serial,
                AuthenticationCode1=_totp(seed, enrolled - 1),
                AuthenticationCode2=_totp(seed, enrolled),
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAuthenticationCode" or attempt == 1:
                raise
        while _counter() <= enrolled:
            time.sleep(2)  # poll-interval: the next TOTP step

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"
    ))
    user_sts = ctx.client("sts", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"],
    })
    # A new access key is refused as unknown until it propagates.
    me = _granted(user_sts.get_caller_identity, "the new access key never became valid",
                  "InvalidClientTokenId")
    assert me["Arn"] == user_arn, f"the new access key resolved to {me['Arn']!r}"

    # A just-created user is refused as a trust principal until it propagates.
    _granted(
        lambda: iam.create_role(
            RoleName=role,
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": user_arn},
                    "Action": "sts:AssumeRole",
                    "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                }],
            }),
            Tags=_MARK,
        ),
        "the role was never created trusting the new user", "MalformedPolicyDocument",
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn}],
    }))

    # A code already spent on enrolment is refused as a replay: wait for a fresh step.
    while _counter() <= enrolled:
        time.sleep(2)  # poll-interval: the next TOTP step

    def assume_with_mfa():
        return user_sts.assume_role(
            RoleArn=role_arn, RoleSessionName="with-mfa",
            SerialNumber=serial, TokenCode=_totp(seed, _counter()),
        )

    # Each attempt is at least one step apart, so no code is offered twice.
    session = None
    for attempt in range(4):
        try:
            session = assume_with_mfa()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 3:
                raise AssertionError(
                    f"the MFA AssumeRole was never granted: {exc.response['Error']!r}"
                ) from exc
        spent = _counter()
        while _counter() <= spent:
            time.sleep(2)  # poll-interval: the next TOTP step
    assert session is not None
    session_arn = session["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/with-mfa", (
        f"the MFA AssumeRole answered the session {session_arn!r}"
    )
    c = session["Credentials"]
    role_iam = ctx.client("iam", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })
    before = _granted(lambda: role_iam.get_role(RoleName=role),
                      "the MFA session was never granted the role's GetRole", "AccessDenied")
    assert before["Role"]["Arn"] == role_arn, f"GetRole answered {before['Role']['Arn']!r}"

    # The trust policy's MFA condition bites: the same user without a code is refused.
    plain = _denial(lambda: user_sts.assume_role(RoleArn=role_arn, RoleSessionName="no-mfa"))
    expected = (
        "AccessDenied",
        f"User: {user_arn} is not authorized to perform: sts:AssumeRole on resource: {role_arn}",
    )
    assert plain == expected, f"AssumeRole without MFA got {plain!r}, expected {expected!r}"

    # Remove the device entirely; the session already issued is not checked for MFA again.
    iam.deactivate_mfa_device(UserName=user, SerialNumber=serial)
    iam.delete_virtual_mfa_device(SerialNumber=serial)
    for attempt in range(10):
        pages = iam.get_paginator("list_virtual_mfa_devices").paginate(AssignmentStatus="Any")
        serials = {d["SerialNumber"] for page in pages for d in page["VirtualMFADevices"]}
        if serial not in serials:
            break
        assert attempt < 9, "the deleted virtual MFA device is still listed"
        time.sleep(2)  # poll-interval: the deletion reaching the listing

    after = role_iam.get_role(RoleName=role)
    assert after["Role"]["Arn"] == role_arn, (
        f"the MFA session's GetRole after the device was deleted answered {after['Role']['Arn']!r}"
    )
    who = ctx.client("sts", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }).get_caller_identity()
    assert who["Arn"] == session_arn, f"the MFA session now resolves to {who['Arn']!r}"

    again = _denial(lambda: user_sts.assume_role(RoleArn=role_arn, RoleSessionName="no-mfa"))
    assert again == expected, (
        f"AssumeRole without MFA after the device was deleted got {again!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
