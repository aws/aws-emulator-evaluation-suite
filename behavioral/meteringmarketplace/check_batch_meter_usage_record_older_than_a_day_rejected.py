"""batch-meter-usage-record-older-than-a-day-rejected."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-meter-usage-record-older-than-a-day-rejected"
GROUP = "usage-window"
SERVICES = ["meteringmarketplace"]

_UNKNOWN_LICENSE = "Provide valid, active LicenseArns for a single product and retry."
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a success fails the check, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"BatchMeterUsage accepted a record it should refuse: {answer!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A record over 24 hours old is TimestampOutOfBoundsException naming its instant (dated before
    last month when 25 hours back lands in last month's end-of-cycle grace); one or 23 hours old,
    not before this month's start, it passes the window and fails only on its unknown license.

    Reference: https://docs.aws.amazon.com/marketplace/latest/APIReference/API_marketplace-metering_BatchMeterUsage.html
    """
    meter = ctx.client("meteringmarketplace")
    license_id = hashlib.sha256(ctx.unique_name("sim2real-behav-lic-").encode()).hexdigest()[:32]
    license_arn = f"arn:aws:license-manager::{ctx.account}:license:l-{license_id}"
    now = datetime.now(timezone.utc).replace(microsecond=0)

    def submit(stamp: datetime):
        record = {
            "Timestamp": stamp,
            "CustomerAWSAccountId": ctx.account,
            "LicenseArn": license_arn,
            "Dimension": "Users",
            "Quantity": 1,
        }
        return lambda: meter.batch_meter_usage(UsageRecords=[record])

    month_start = now.replace(day=1, hour=0, minute=0, second=0)
    for label, stamp in (
        ("one hour", now - timedelta(hours=1)),
        ("23 hours", max(now - timedelta(hours=23), month_start)),
    ):
        code, message = _refusal(submit(stamp))
        assert code == "InvalidLicenseException", (
            f"a record {label} old should pass the window and fail on its license, "
            f"got {code!r}: {message!r}"
        )
        assert message == _UNKNOWN_LICENSE, f"unknown-license message was {message!r}"

    stale = now - timedelta(hours=25)
    if stale < month_start:
        stale = (month_start - timedelta(days=1)).replace(day=1) - timedelta(hours=1)
    code, message = _refusal(submit(stale))
    assert code == "TimestampOutOfBoundsException", (
        f"a record from {stale.isoformat()} should be outside the window, got {code!r}: {message!r}"
    )
    shape = _STAMP.sub("<instant>", message)
    assert shape == "Timestamp <instant> is out of allowed range", (
        f"stale-record message was {message!r}"
    )
    named = _STAMP.findall(message)
    assert named == [stale.strftime("%Y-%m-%dT%H:%M:%SZ")], (
        f"stale-record message named {named!r}, not the record's own instant"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
