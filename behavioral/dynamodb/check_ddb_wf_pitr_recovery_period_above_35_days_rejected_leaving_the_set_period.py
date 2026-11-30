"""ddb-wf-pitr-recovery-period-above-35-days-rejected-leaving-the-set-period."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-wf-pitr-recovery-period-above-35-days-rejected-leaving-the-set-period"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Enabling PITR with RecoveryPeriodInDays 7, then 14, is reported back; 36 is rejected and the period stays 14.

    The recovery period is a 1-35 day setting distinct from the 35-day default.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateContinuousBackups.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-pitr-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})

    def set_period(days: int) -> dict:
        return ddb.update_continuous_backups(
            TableName=name, PointInTimeRecoverySpecification={
                "PointInTimeRecoveryEnabled": True, "RecoveryPeriodInDays": days})

    for days in (7, 14):
        _retry_unavailable(lambda d=days: set_period(d))
        pitr = _poll_pitr(ddb, name, days)
        assert (pitr["PointInTimeRecoveryStatus"], pitr["RecoveryPeriodInDays"]) == ("ENABLED", days), (
            f"after enabling PITR with RecoveryPeriodInDays {days} the table reports {pitr!r}"
        )

    got = _error(lambda: set_period(36))
    want = ("ValidationException",
            "1 validation error detected: Value '36' at "
            "'pointInTimeRecoverySpecification.recoveryPeriodInDays' failed to satisfy constraint: "
            "Member must have value less than or equal to 35")
    assert got == want, f"RecoveryPeriodInDays 36 raised {got!r}, expected {want!r}"
    pitr = ddb.describe_continuous_backups(TableName=name)["ContinuousBackupsDescription"][
        "PointInTimeRecoveryDescription"]
    assert (pitr["PointInTimeRecoveryStatus"], pitr.get("RecoveryPeriodInDays")) == ("ENABLED", 14), (
        f"after the rejected 36-day update the table reports {pitr!r}, expected PITR ENABLED with "
        f"the 14-day period it already had"
    )


def _retry_unavailable(fn, timeout_s: float = 120.0):
    """Call fn(), retrying while a just-created table reports continuous backups unavailable."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"continuous backups stayed unavailable for {timeout_s}s") from exc
            time.sleep(5.0)


def _poll_pitr(ddb, table: str, days: int, timeout_s: float = 120.0) -> dict:
    """The PITR description once it reports ENABLED with ``days``; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"][
            "PointInTimeRecoveryDescription"]
        if last.get("PointInTimeRecoveryStatus") == "ENABLED" and last.get("RecoveryPeriodInDays") == days:
            return last
        time.sleep(3.0)
    raise AssertionError(f"PITR did not report ENABLED with {days} days within {timeout_s}s: {last!r}")


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises. RAISES when the call unexpectedly succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call SUCCEEDED; a recovery period above 35 days must be rejected")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
