"""restore-reissued-with-fewer-days-shortens-expiry-from-now."""
from __future__ import annotations

import datetime as dt
import email.utils
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-reissued-with-fewer-days-shortens-expiry-from-now"
GROUP = "archive-restore"
SERVICES = ["s3"]

#: An Expedited retrieval from S3 Glacier Flexible Retrieval is documented at 1-5 minutes.
_RESTORE_TIMEOUT_S = 600.0
_KEY = "ledger/2019.csv"
_BODY = b"year,total\n2019,4410\n"
_FIRST_DAYS = 4
_SECOND_DAYS = 1
_EXPIRY = re.compile(r'expiry-date="([^"]+)"')


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-rstshort-")
    create = {"Bucket": name}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def drop() -> None:
        try:
            s3.delete_object(Bucket=name, Key=_KEY)
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(drop)
    return name


def _restore_header(s3, bucket: str) -> str:
    return s3.head_object(Bucket=bucket, Key=_KEY).get("Restore") or ""


def _expiry(header: str) -> dt.datetime:
    found = _EXPIRY.search(header)
    assert found, f"the Restore header carries no expiry-date: {header!r}"
    return email.utils.parsedate_to_datetime(found.group(1))


def _next_midnight(at: dt.datetime) -> dt.datetime:
    """The first UTC midnight strictly after ``at``, the rounding S3 applies to a restore expiry."""
    day = at.astimezone(dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return day + dt.timedelta(days=1)


def _poll(ctx, read, done, what: str, budget_s: float):
    left = ctx.time_left()
    budget = budget_s if left is None else max(10.0, min(budget_s, left - 60.0))
    give_up = time.monotonic() + budget
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {seen!r}")
        # Backs off from 2 s to 15 s so a five-minute retrieval costs a few dozen reads.
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Re-issuing RestoreObject on an already restored copy answers 200 and recomputes the expiry
    from the time of the new request, so fewer days move the expiry earlier, not later.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/restoring-objects.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, StorageClass="GLACIER")

    first = s3.restore_object(Bucket=bucket, Key=_KEY, RestoreRequest={
        "Days": _FIRST_DAYS, "GlacierJobParameters": {"Tier": "Expedited"}})
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the first restore answered {first['ResponseMetadata']['HTTPStatusCode']}, expected 202"
    )
    restored = _poll(ctx, lambda: _restore_header(s3, bucket),
                     lambda h: 'ongoing-request="false"' in h,
                     "the first restore completing", _RESTORE_TIMEOUT_S)
    first_expiry = _expiry(restored)
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert body == _BODY, f"the restored copy returned {body!r}, expected {_BODY!r}"

    before = dt.datetime.now(dt.timezone.utc)
    again = s3.restore_object(Bucket=bucket, Key=_KEY, RestoreRequest={"Days": _SECOND_DAYS})
    after = dt.datetime.now(dt.timezone.utc)
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"re-issuing the restore of a restored copy answered "
        f"{again['ResponseMetadata']['HTTPStatusCode']}, expected 200"
    )

    # The new period counts from the re-issue: midnight after (now + 1 day), whichever side of a
    # midnight the request landed on while it was in flight.
    span = dt.timedelta(days=_SECOND_DAYS)
    expected = {_next_midnight(before + span), _next_midnight(after + span)}
    updated = _poll(ctx, lambda: _restore_header(s3, bucket),
                    lambda h: 'ongoing-request="false"' in h and _expiry(h) != first_expiry,
                    "the re-issued restore changing the expiry", 120.0)
    second_expiry = _expiry(updated)
    assert second_expiry in expected, (
        f"after re-issuing with Days={_SECOND_DAYS} the expiry is {second_expiry.isoformat()}, "
        f"expected one of {sorted(e.isoformat() for e in expected)}"
    )
    assert second_expiry < first_expiry, (
        f"fewer days left the expiry at {second_expiry.isoformat()}, not before the first "
        f"restore's {first_expiry.isoformat()}"
    )
    still = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert still == _BODY, f"after the re-issue the restored copy returned {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
