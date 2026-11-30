"""delete-user-with-enabled-mfa-device-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-with-enabled-mfa-device-rejected"
GROUP = "state_machine"
SERVICES = ["iam"]


def _totp(key: bytes, at: float) -> str:
    counter = struct.pack(">Q", int(at) // 30)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 15
    return "%06d" % ((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000)


def _enable(iam, user: str, serial: str, key: bytes) -> None:
    """EnableMFADevice with two consecutive codes, retried once across a 30-second step."""
    for attempt in range(2):
        now = time.time()
        try:
            iam.enable_mfa_device(
                UserName=user, SerialNumber=serial,
                AuthenticationCode1=_totp(key, now - 30), AuthenticationCode2=_totp(key, now),
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAuthenticationCode" or attempt:
                raise
            time.sleep(31 - (time.time() % 30))


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message") or ""
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_DELETE_CONFLICT = (
    "DeleteConflict", "Cannot delete entity, must remove tokens from principal first."
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteUser is refused DeleteConflict while an MFA device is enabled for the user; the user
    and the device survive the refusal, and the identical call succeeds once the device is
    deactivated.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUser.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-mfadel-")
    baseline = ctx.unique_name("sim2real-behav-mfadel-base-")
    device = ctx.unique_name("sim2real-behav-mfadel-dev-")

    # Positive control: a user with no MFA device deletes cleanly.
    iam.create_user(UserName=baseline)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=baseline), "NoSuchEntity"))
    iam.delete_user(UserName=baseline)
    baseline_gone = _error(lambda: iam.get_user(UserName=baseline))
    assert baseline_gone == ("NoSuchEntity", f"The user with name {baseline} cannot be found."), (
        f"the baseline user must be gone after DeleteUser, GetUser answered {baseline_gone!r}"
    )

    iam.create_user(UserName=user)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    created = iam.create_virtual_mfa_device(VirtualMFADeviceName=device)["VirtualMFADevice"]
    serial = created["SerialNumber"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_virtual_mfa_device(SerialNumber=serial), "NoSuchEntity")
    )
    _enable(iam, user, serial, base64.b32decode(created["Base32StringSeed"]))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.deactivate_mfa_device(UserName=user, SerialNumber=serial), "NoSuchEntity"
        )
    )

    got = _error(lambda: iam.delete_user(UserName=user))
    assert got == _DELETE_CONFLICT, (
        f"DeleteUser with an enabled MFA device must return {_DELETE_CONFLICT!r}, got {got!r}"
    )
    assert iam.get_user(UserName=user)["User"]["UserName"] == user, "the refused delete kept the user"
    assigned = {
        d["SerialNumber"]: d.get("User", {}).get("UserName")
        for page in iam.get_paginator("list_virtual_mfa_devices").paginate(AssignmentStatus="Assigned")
        for d in page["VirtualMFADevices"]
    }
    assert assigned.get(serial) == user, (
        f"the device must stay assigned to {user!r} after the refused delete, got {assigned.get(serial)!r}"
    )

    # Restore: deactivate the device, then the identical DeleteUser call must now succeed.
    iam.deactivate_mfa_device(UserName=user, SerialNumber=serial)
    iam.delete_user(UserName=user)
    gone = _error(lambda: iam.get_user(UserName=user))
    assert gone == ("NoSuchEntity", f"The user with name {user} cannot be found."), (
        f"the user must be gone once the delete is no longer blocked, GetUser answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
