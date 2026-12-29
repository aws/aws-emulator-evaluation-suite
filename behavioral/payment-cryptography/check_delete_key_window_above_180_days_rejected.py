"""delete-key-window-above-180-days-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-window-above-180-days-rejected"
GROUP = "deletion"
SERVICES = ["payment-cryptography"]

_DAY_S = 86400.0
# Both schedules are stamped by the service seconds apart; an hour of slack admits no other
# whole-day window.
_SLACK_S = 3600.0


def _retire_key(pc, arn: str) -> None:
    """Bring the key back from any longer schedule, then schedule it at the shortest window."""
    try:
        state = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
        if state == "DELETE_PENDING":
            pc.restore_key(KeyIdentifier=arn)
        pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    after = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
    if after != "DELETE_PENDING":
        raise AssertionError(f"key left in state {after!r} after DeleteKey, not DELETE_PENDING")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteKey refuses a 181-day waiting period and leaves the key usable; 180 days, the limit,
    schedules deletion 177 days later than a 3-day schedule of the same restored key.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/APIReference/API_DeleteKey.html
    """
    pc = ctx.client("payment-cryptography")
    created = pc.create_key(
        KeyAttributes={
            "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyAlgorithm": "AES_128",
            "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
        },
        Exportable=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    arn = created["KeyArn"]
    ctx.on_cleanup(lambda a=arn: _retire_key(pc, a))
    assert created["KeyState"] == "CREATE_COMPLETE", (
        f"new key is in state {created['KeyState']!r}, expected 'CREATE_COMPLETE'"
    )

    try:
        pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=181)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("DeleteKey accepted a 181-day waiting period")
    want = (
        "ValidationException",
        "1 validation error detected: Value '181' at 'deleteKeyInDays' failed to satisfy "
        "constraint: Member must have value less than or equal to 180",
    )
    assert got == want, f"a 181-day window was refused with {got!r}, expected {want!r}"

    untouched = pc.get_key(KeyIdentifier=arn)["Key"]
    assert untouched["KeyState"] == "CREATE_COMPLETE", (
        f"after the refused delete the key is {untouched['KeyState']!r}, expected 'CREATE_COMPLETE'"
    )
    assert "DeletePendingTimestamp" not in untouched, (
        f"the refused delete left DeletePendingTimestamp {untouched['DeletePendingTimestamp']!r}"
    )

    scheduled = pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=180)["Key"]
    assert scheduled["KeyState"] == "DELETE_PENDING", (
        f"a 180-day delete left the key {scheduled['KeyState']!r}, expected 'DELETE_PENDING'"
    )
    due_long = pc.get_key(KeyIdentifier=arn)["Key"]["DeletePendingTimestamp"].timestamp()

    pc.restore_key(KeyIdentifier=arn)
    restored = pc.get_key(KeyIdentifier=arn)["Key"]
    assert restored["KeyState"] == "CREATE_COMPLETE", (
        f"after RestoreKey the key is {restored['KeyState']!r}, expected 'CREATE_COMPLETE'"
    )

    short = pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)["Key"]
    assert short["KeyState"] == "DELETE_PENDING", (
        f"a 3-day delete left the key {short['KeyState']!r}, expected 'DELETE_PENDING'"
    )
    due_short = pc.get_key(KeyIdentifier=arn)["Key"]["DeletePendingTimestamp"].timestamp()
    gap_days = (due_long - due_short) / _DAY_S
    assert abs(due_long - due_short - 177 * _DAY_S) <= _SLACK_S, (
        f"the 180-day schedule falls {gap_days:.3f} days after the 3-day one, expected 177"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
