"""put-object-retention-event-hold-reads-back-and-release-fixes-the-retain-until-date."""
from __future__ import annotations

import datetime as dt
import email.utils
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-retention-event-hold-reads-back-and-release-fixes-the-retain-until-date"
GROUP = "object-lock"
SERVICES = ["s3"]

_HOLD_DAYS = 2
# Clock skew and the one-second resolution of the HTTP Date header.
_SKEW = dt.timedelta(seconds=5)
# Longer than twice the skew, so a date taken at release cannot pass for one taken while held.
_HELD_ADVANCE = dt.timedelta(seconds=11)
_FIXED_PAUSE = dt.timedelta(seconds=6)


def _lock_bucket(ctx, s3, stem: str) -> str:
    """An Object Lock bucket of the check's own, torn down with every version it holds."""
    name = ctx.unique_name(stem).lower()[:63]
    args = {"Bucket": name, "ObjectLockEnabledForBucket": True}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_lock_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_lock_bucket(s3, bucket: str) -> None:
    """Release any event hold, delete each version past governance, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions") or []:
                held = s3.get_object_retention(
                    Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"]
                )["Retention"]
                if held.get("EventHold") == "ON":
                    s3.put_object_retention(
                        Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                        Retention={"Mode": held["Mode"], "EventHold": "OFF"},
                        BypassGovernanceRetention=True,
                    )
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                 BypassGovernanceRetention=True)
            for m in page.get("DeleteMarkers") or []:
                s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _served_at(resp) -> dt.datetime:
    """The target's own clock: the HTTP Date header of one response."""
    return email.utils.parsedate_to_datetime(resp["ResponseMetadata"]["HTTPHeaders"]["date"])


def _within(label: str, got, low: dt.datetime, high: dt.datetime) -> None:
    assert got is not None and low - _SKEW <= got <= high + _SKEW, (
        f"{label}: RetainUntilDate {got!r} is outside [{low.isoformat()}, {high.isoformat()}] "
        f"(plus {_SKEW.total_seconds():.0f} s either side)"
    )


def _deadline(ctx) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(1.0, min(30.0, left - 15.0))


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """While an event hold put by PutObjectRetention is on, its retain-until date reads back as the
    read time plus its duration; releasing it fixes the date at the release time plus the duration.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html
    """
    s3 = ctx.client("s3")
    bucket = _lock_bucket(ctx, s3, "sim2real-evh-")
    hold = dt.timedelta(days=_HOLD_DAYS)

    version = s3.put_object(Bucket=bucket, Key="contract.txt", Body=b"signed")["VersionId"]
    put = s3.put_object_retention(
        Bucket=bucket, Key="contract.txt", VersionId=version,
        Retention={"Mode": "GOVERNANCE", "EventHold": "ON",
                   "EventHoldDuration": {"Days": _HOLD_DAYS}},
    )
    first = s3.get_object_retention(Bucket=bucket, Key="contract.txt", VersionId=version)
    held = first["Retention"]
    assert held.get("Mode") == "GOVERNANCE", f"held Mode reads back as {held!r}"
    assert held.get("EventHold") == "ON", f"held EventHold reads back as {held!r}"
    assert held.get("EventHoldDuration") == {"Days": _HOLD_DAYS}, (
        f"held EventHoldDuration reads back as {held.get('EventHoldDuration')!r}"
    )
    _within("while held", held.get("RetainUntilDate"), _served_at(put) + hold,
            _served_at(first) + hold)

    head =s3.head_object(Bucket=bucket, Key="contract.txt", VersionId=version)
    assert (head.get("ObjectLockMode"), head.get("ObjectLockEventHold"),
            head.get("ObjectLockEventHoldDurationDays")) == ("GOVERNANCE", "ON", _HOLD_DAYS), (
        f"HeadObject reports mode {head.get('ObjectLockMode')!r}, hold "
        f"{head.get('ObjectLockEventHold')!r}, days {head.get('ObjectLockEventHoldDurationDays')!r}"
    )

    yearly = s3.put_object(Bucket=bucket, Key="ledger.txt", Body=b"open")["VersionId"]
    s3.put_object_retention(
        Bucket=bucket, Key="ledger.txt", VersionId=yearly,
        Retention={"Mode": "GOVERNANCE", "EventHold": "ON", "EventHoldDuration": {"Years": 1}},
    )
    by_years = s3.get_object_retention(Bucket=bucket, Key="ledger.txt", VersionId=yearly)["Retention"]
    assert by_years.get("EventHoldDuration") == {"Years": 1}, (
        f"a duration put in Years reads back as {by_years.get('EventHoldDuration')!r}"
    )
    yearly_head = s3.head_object(Bucket=bucket, Key="ledger.txt", VersionId=yearly)
    assert (yearly_head.get("ObjectLockEventHoldDurationYears"),
            yearly_head.get("ObjectLockEventHoldDurationDays")) == (1, None), (
        f"HeadObject reports years {yearly_head.get('ObjectLockEventHoldDurationYears')!r}, "
        f"days {yearly_head.get('ObjectLockEventHoldDurationDays')!r}"
    )

    # While held, the date follows the clock: poll until a read reports it well past the first one.
    deadline = _deadline(ctx)
    while True:
        later = s3.get_object_retention(Bucket=bucket, Key="contract.txt", VersionId=version)
        moved = later["Retention"].get("RetainUntilDate")
        if moved is not None and moved - held["RetainUntilDate"] >= _HELD_ADVANCE:
            break
        assert time.monotonic() < deadline, (
            f"while held, RetainUntilDate read {moved!r} after {held['RetainUntilDate']!r} "
            f"as the target's clock reached {_served_at(later).isoformat()}"
        )
        time.sleep(1)
    _within("while held, read later", moved, _served_at(later) + hold, _served_at(later) + hold)

    release = s3.put_object_retention(
        Bucket=bucket, Key="contract.txt", VersionId=version,
        Retention={"Mode": "GOVERNANCE", "EventHold": "OFF"},
    )
    after = s3.get_object_retention(Bucket=bucket, Key="contract.txt", VersionId=version)
    released = after["Retention"]
    assert released.get("EventHold") == "OFF", f"released EventHold reads back as {released!r}"
    assert released.get("Mode") == "GOVERNANCE", f"released Mode reads back as {released!r}"
    _within("after release", released.get("RetainUntilDate"),
            _served_at(release) + hold, _served_at(after) + hold)
    assert released["RetainUntilDate"] - held["RetainUntilDate"] >= _HELD_ADVANCE, (
        f"the released date {released['RetainUntilDate']!r} is not at least "
        f"{_HELD_ADVANCE.total_seconds():.0f} s past the first held date {held['RetainUntilDate']!r}"
    )

    # Once released, the date no longer follows the clock: a read after a pause returns it unchanged.
    deadline = _deadline(ctx)
    while True:
        released_head = s3.head_object(Bucket=bucket, Key="contract.txt", VersionId=version)
        if _served_at(released_head) - _served_at(after) >= _FIXED_PAUSE:
            break
        assert time.monotonic() < deadline, (
            f"the target's clock stayed at {_served_at(released_head).isoformat()} "
            f"from {_served_at(after).isoformat()}"
        )
        time.sleep(1)
    fixed = s3.get_object_retention(Bucket=bucket, Key="contract.txt", VersionId=version)
    assert fixed["Retention"].get("RetainUntilDate") == released["RetainUntilDate"], (
        f"after release, RetainUntilDate moved from {released['RetainUntilDate']!r} to "
        f"{fixed['Retention'].get('RetainUntilDate')!r}"
    )
    assert released_head.get("ObjectLockEventHold") == "OFF", (
        f"HeadObject after release reports hold {released_head.get('ObjectLockEventHold')!r}"
    )
    assert released_head.get("ObjectLockRetainUntilDate") == released["RetainUntilDate"], (
        f"HeadObject date {released_head.get('ObjectLockRetainUntilDate')!r} differs from "
        f"GetObjectRetention date {released['RetainUntilDate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
