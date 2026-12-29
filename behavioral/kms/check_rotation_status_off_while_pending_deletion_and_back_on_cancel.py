"""rotation-status-off-while-pending-deletion-and-back-on-cancel."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rotation-status-off-while-pending-deletion-and-back-on-cancel"
GROUP = "key-rotation"
SERVICES = ["kms"]

_TAG = [{"TagKey": "sim2real", "TagValue": "rotation-pending-deletion"}]
_PERIOD = 180
_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _schedule_removal(kms, key_id):
    """Schedule the key for deletion at the 7-day minimum; an already pending key is confirmed."""

    def undo() -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code == "KMSInvalidStateException":
                state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                if state == "PendingDeletion":
                    return
            raise

    return undo


def _rotation_until(kms, key_id, enabled, deadline_s):
    """GetKeyRotationStatus polled until KeyRotationEnabled reads ``enabled``; raises on timeout."""
    end = time.monotonic() + deadline_s
    while True:
        status = kms.get_key_rotation_status(KeyId=key_id)
        if status["KeyRotationEnabled"] is enabled:
            return status
        if time.monotonic() > end:
            raise AssertionError(
                f"KeyRotationEnabled stayed {status['KeyRotationEnabled']!r}, expected {enabled!r}"
            )
        time.sleep(1.0)


def _key_state_until(kms, key_id, want, deadline_s):
    """DescribeKey polled until KeyState equals ``want``; raises naming the last state on timeout."""
    end = time.monotonic() + deadline_s
    while True:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state == want:
            return
        if time.monotonic() > end:
            raise AssertionError(f"a cancelled deletion left the key {state!r}, expected {want!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key pending deletion reads rotation off and refuses EnableKeyRotation; cancelling the
    deletion restores the original rotation status and its custom period.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_GetKeyRotationStatus.html
    """
    kms = ctx.client("kms")
    left = ctx.time_left()
    wait_s = 60.0 if left is None else max(10.0, min(60.0, left / 6))

    key = kms.create_key(Description=ctx.unique_name("sim2real-rot-pending-"), Tags=_TAG)
    key_id = key["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_schedule_removal(kms, key_id))
    arn = key["KeyMetadata"]["Arn"]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey returned KeyId {key_id!r}, not a UUID"
    assert re.fullmatch(rf"arn:[^:]+:kms:{ctx.region}:{ctx.account}:key/{key_id}", arn), (
        f"CreateKey returned Arn {arn!r} for key {key_id!r}"
    )

    kms.enable_key_rotation(KeyId=key_id, RotationPeriodInDays=_PERIOD)
    before = _rotation_until(kms, key_id, True, wait_s)
    assert before["RotationPeriodInDays"] == _PERIOD, (
        f"rotation period read {before.get('RotationPeriodInDays')!r}, expected {_PERIOD}"
    )

    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    pending = _rotation_until(kms, key_id, False, wait_s)
    assert "NextRotationDate" not in pending, (
        f"a key pending deletion still reports NextRotationDate {pending.get('NextRotationDate')!r}"
    )

    got = _refusal(lambda: kms.enable_key_rotation(KeyId=key_id, RotationPeriodInDays=_PERIOD))
    want = ("KMSInvalidStateException", f"{arn} is pending deletion.")
    assert got == want, f"EnableKeyRotation on a key pending deletion: expected {want!r}, got {got!r}"

    kms.cancel_key_deletion(KeyId=key_id)
    _key_state_until(kms, key_id, "Disabled", wait_s)
    after = _rotation_until(kms, key_id, True, wait_s)
    assert after["RotationPeriodInDays"] == _PERIOD, (
        f"after cancel the period read {after.get('RotationPeriodInDays')!r}, expected {_PERIOD}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
