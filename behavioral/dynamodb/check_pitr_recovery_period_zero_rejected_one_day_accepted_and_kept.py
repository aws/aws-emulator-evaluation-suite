"""pitr-recovery-period-zero-rejected-one-day-accepted-and-kept."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pitr-recovery-period-zero-rejected-one-day-accepted-and-kept"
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
    """UpdateContinuousBackups, waiting out the documented not-yet-available answer of a new table."""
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
    """A PITR recovery period of 0 days is refused below its 1-day minimum, while 1 day, the legal
    neighbour, is accepted and still reported after the refusal.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/PointInTimeRecovery_Howitworks.html
    """
    ddb = ctx.client("dynamodb")
    # The SDK's own minimum check is turned off so that the service itself judges 0.
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-pitrmin-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    _set_pitr(ddb, table, {"PointInTimeRecoveryEnabled": True, "RecoveryPeriodInDays": 1})
    _await_pitr(ddb, table, "ENABLED", 1)

    got = _refusal(lambda: unchecked.update_continuous_backups(
        TableName=table,
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True, "RecoveryPeriodInDays": 0}))
    want = ("ValidationException",
            "1 validation error detected: Value '0' at "
            "'pointInTimeRecoverySpecification.recoveryPeriodInDays' failed to satisfy constraint: "
            "Member must have value greater than or equal to 1")
    assert got == want, f"RecoveryPeriodInDays 0 gave {got!r}, expected {want!r}"

    after = _pitr(ddb, table)
    assert (after.get("PointInTimeRecoveryStatus"), after.get("RecoveryPeriodInDays")) == ("ENABLED", 1), (
        f"after the refused 0-day period PITR reads {after!r}, expected ENABLED with the 1-day period"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
