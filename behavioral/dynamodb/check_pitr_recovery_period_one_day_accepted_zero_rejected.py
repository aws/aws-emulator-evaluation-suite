"""pitr-recovery-period-one-day-accepted-zero-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pitr-recovery-period-one-day-accepted-zero-rejected"
GROUP = "continuous-backups"
SERVICES = ["dynamodb"]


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


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _set_period(ddb, table: str, days: int):
    """UpdateContinuousBackups enabling PITR with ``days``, waiting out a new table's backups setup."""
    spec = {"PointInTimeRecoveryEnabled": True, "RecoveryPeriodInDays": days}
    delay = 1.0
    for _ in range(10):
        try:
            return ddb.update_continuous_backups(TableName=table, PointInTimeRecoverySpecification=spec)
        except ClientError as exc:
            # Continuous backups become available shortly after a table turns ACTIVE.
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("continuous backups stayed unavailable on the ACTIVE table after 10 attempts")


def _pitr(ddb, table: str) -> dict:
    desc = ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"]
    return desc["PointInTimeRecoveryDescription"]


def _await_period(ddb, table: str, days: int, budget_s: float = 120.0) -> dict:
    """The PITR description once it reports ENABLED with ``days``; raises on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        last = _pitr(ddb, table)
        if last.get("PointInTimeRecoveryStatus") == "ENABLED" and last.get("RecoveryPeriodInDays") == days:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"PITR never reported ENABLED with {days} day(s); last read {last!r}")
        time.sleep(2)


def _rejection(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it was accepted: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The PITR recovery period bottoms out at 1 day: RecoveryPeriodInDays 1 is set and read back,
    0 is refused, and the table keeps its 1-day period.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateContinuousBackups.html
    """
    ddb = ctx.client("dynamodb")
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-pitr-min-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    resp = _set_period(ddb, table, 1)
    echoed = resp["ContinuousBackupsDescription"]["PointInTimeRecoveryDescription"]
    assert echoed.get("RecoveryPeriodInDays") == 1, (
        f"enabling PITR with a 1-day period answered {echoed!r}"
    )
    read_back = _await_period(ddb, table, 1)
    assert read_back["PointInTimeRecoveryStatus"] == "ENABLED", f"PITR read back as {read_back!r}"

    got = _rejection(lambda: raw.update_continuous_backups(
        TableName=table,
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True, "RecoveryPeriodInDays": 0},
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '0' at "
        "'pointInTimeRecoverySpecification.recoveryPeriodInDays' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    )
    assert got == want, f"RecoveryPeriodInDays 0 gave {got!r}, expected {want!r}"

    after = _pitr(ddb, table)
    assert (after.get("PointInTimeRecoveryStatus"), after.get("RecoveryPeriodInDays")) == ("ENABLED", 1), (
        f"after the refused 0-day period the table reports {after!r}, expected ENABLED with 1 day"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
