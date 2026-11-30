"""restored-copy-expiry-is-days-after-completion-rounded-up-to-utc-midnight."""
from __future__ import annotations

import datetime
import email.utils
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restored-copy-expiry-is-days-after-completion-rounded-up-to-utc-midnight"
GROUP = "restore"
SERVICES = ["s3"]

_DAYS = 2
_EXPIRY = re.compile(r'expiry-date="([^"]+)"')


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to the check's remaining time less a margin, never below 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _next_utc_midnight(instant: datetime.datetime) -> datetime.datetime:
    """The first 00:00 UTC strictly after ``instant``."""
    day = instant.astimezone(datetime.timezone.utc).date() + datetime.timedelta(days=1)
    return datetime.datetime(day.year, day.month, day.day, tzinfo=datetime.timezone.utc)


def _delete_object(s3, bucket: str, key: str) -> None:
    try:
        s3.delete_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise


def _delete_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _await_restored(ctx, s3, bucket: str, key: str, requested: datetime.datetime):
    """The completed restore's Restore header and the latest instant it was still ongoing.

    That instant is taken before the last read that saw the restore ongoing, so completion follows
    it; with no such read it is the request time. Raises at the deadline.
    """
    budget = _wait_s(ctx, 1500.0)
    deadline = time.monotonic() + budget
    delay = 2.0
    pending_at = requested
    while True:
        asked = datetime.datetime.now(datetime.timezone.utc)
        header = s3.head_object(Bucket=bucket, Key=key).get("Restore", "")
        if 'ongoing-request="false"' in header:
            return header, pending_at
        pending_at = asked
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"the restore had not completed within {budget:.0f}s: {header!r}")
        time.sleep(delay)
        # Backs off because an expedited restore takes minutes, keeping the read count small.
        delay = min(delay * 1.6, 20.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A restored copy of a GLACIER object expires at the first 00:00 UTC after its completion
    time plus the requested Days, and the restored copy serves the original bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/archived-objects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rstexp-").lower()
    params: dict = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "archive/ledger.txt"
    body = b"ledger line one\nledger line two\n"
    s3.put_object(Bucket=bucket, Key=key, Body=body, StorageClass="GLACIER")
    ctx.on_cleanup(lambda: _delete_object(s3, bucket, key))

    requested = datetime.datetime.now(datetime.timezone.utc)
    s3.restore_object(
        Bucket=bucket,
        Key=key,
        RestoreRequest={"Days": _DAYS, "GlacierJobParameters": {"Tier": "Expedited"}},
    )
    header, pending_at = _await_restored(ctx, s3, bucket, key, requested)
    observed = datetime.datetime.now(datetime.timezone.utc)

    match = _EXPIRY.search(header)
    assert match, f"a completed restore carries no expiry-date: {header!r}"
    expiry = email.utils.parsedate_to_datetime(match.group(1)).astimezone(datetime.timezone.utc)
    assert (expiry.hour, expiry.minute, expiry.second) == (0, 0, 0), (
        f"the expiry {expiry.isoformat()} is not at midnight UTC"
    )
    # The restore completed after the last read that saw it ongoing and before the read that saw
    # it complete, so the expiry is bounded by the midnights after those instants plus Days.
    span = datetime.timedelta(days=_DAYS)
    earliest = _next_utc_midnight(pending_at + span)
    latest = _next_utc_midnight(observed + span)
    assert earliest <= expiry <= latest, (
        f"expiry {expiry.isoformat()} lies outside {earliest.isoformat()}..{latest.isoformat()}, "
        f"the next midnights after the last ongoing read+{_DAYS}d and the completed read+{_DAYS}d"
    )

    got = s3.get_object(Bucket=bucket, Key=key)
    assert got["Body"].read() == body, "the restored copy does not serve the archived bytes"
    assert got.get("StorageClass") == "GLACIER", (
        f"the restored object reports storage class {got.get('StorageClass')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
