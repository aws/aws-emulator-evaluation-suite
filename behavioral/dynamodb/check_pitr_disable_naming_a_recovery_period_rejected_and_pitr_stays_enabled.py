"""pitr-disable-naming-a-recovery-period-rejected-and-pitr-stays-enabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pitr-disable-naming-a-recovery-period-rejected-and-pitr-stays-enabled"
GROUP = "point-in-time-recovery"
SERVICES = ["dynamodb"]


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only not-found means already deleted."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _set_pitr(ddb, table: str, spec: dict) -> None:
    """UpdateContinuousBackups, waiting out the documented not-yet-available answer."""
    delay = 2.0
    for attempt in range(10):
        try:
            ddb.update_continuous_backups(TableName=table, PointInTimeRecoverySpecification=spec)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _pitr(ddb, table: str) -> dict:
    return ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"][
        "PointInTimeRecoveryDescription"]


def _await_pitr(ddb, table: str, status: str, days, timeout_s: float = 120.0) -> dict:
    """Poll until PITR reports ``status`` with RecoveryPeriodInDays ``days`` (None: absent)."""
    deadline = time.monotonic() + timeout_s
    while True:
        seen = _pitr(ddb, table)
        if seen.get("PointInTimeRecoveryStatus") == status and seen.get("RecoveryPeriodInDays") == days:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"PITR never reported {status} with {days!r} days in {timeout_s}s: {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Disabling PITR while naming a recovery period is refused and PITR keeps its 3-day period;
    the same disable without the period succeeds, and re-enabling with none restores the 35-day default.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_PointInTimeRecoverySpecification.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pitrdis-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    _set_pitr(ddb, table, {"PointInTimeRecoveryEnabled": True, "RecoveryPeriodInDays": 3})
    _await_pitr(ddb, table, "ENABLED", 3)

    got = _refusal(lambda: ddb.update_continuous_backups(
        TableName=table,
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": False, "RecoveryPeriodInDays": 3}))
    want = ("ValidationException",
            "Invalid Request: Cannot specify RecoveryPeriodInDays when disabling point-in-time recovery.")
    assert got == want, f"disabling PITR with a recovery period gave {got!r}, expected {want!r}"

    kept = _pitr(ddb, table)
    assert (kept.get("PointInTimeRecoveryStatus"), kept.get("RecoveryPeriodInDays")) == ("ENABLED", 3), (
        f"after the refused disable PITR reads {kept!r}, expected ENABLED with its 3-day period"
    )

    _set_pitr(ddb, table, {"PointInTimeRecoveryEnabled": False})
    _await_pitr(ddb, table, "DISABLED", None)

    _set_pitr(ddb, table, {"PointInTimeRecoveryEnabled": True})
    restored = _await_pitr(ddb, table, "ENABLED", 35)
    assert restored["RecoveryPeriodInDays"] == 35, f"re-enabling with no period read {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
