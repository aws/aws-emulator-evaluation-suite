"""dated-expiration-header-withdrawn-when-lifecycle-configuration-deleted."""
from __future__ import annotations

import datetime
import email.utils
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dated-expiration-header-withdrawn-when-lifecycle-configuration-deleted"
GROUP = "lifecycle-expiration"
SERVICES = ["s3"]

_RULE = "close-quarter-drafts"
_MATCHED = "drafts/q3-forecast.csv"
_UNMATCHED = "final/q3-forecast.csv"
_LATE = "drafts/q4-forecast.csv"


def _wait_header(s3, bucket: str, key: str, want, ctx):
    """Poll HeadObject until its Expiration header equals ``want`` (None for absent).

    A lifecycle change can take minutes to reach every object read, so the wait spans most of
    the time left rather than a fixed share of it.
    """
    left = ctx.time_left()
    deadline = time.monotonic() + max(15.0, min(240.0, (left or 240.0) - 45.0))
    while True:
        seen = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"Expiration header on {key!r} stayed {seen!r}, expected {want!r}")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        listing = s3.list_objects_v2(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for item in listing.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A date-based expiration shows on each matching object's Expiration header, old and new, and
    deleting the lifecycle configuration withdraws it from every object while the data stays.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dexp-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key in (_MATCHED, _UNMATCHED):
        s3.put_object(Bucket=bucket, Key=key, Body=f"rows for {key}".encode())

    today = datetime.datetime.now(datetime.timezone.utc).date()
    expiry = datetime.datetime.combine(
        today + datetime.timedelta(days=45), datetime.time(0, 0), tzinfo=datetime.timezone.utc
    )
    expected = f'expiry-date="{email.utils.format_datetime(expiry, usegmt=True)}", rule-id="{_RULE}"'

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": [{
            "ID": _RULE, "Status": "Enabled", "Filter": {"Prefix": "drafts/"},
            "Expiration": {"Date": expiry},
        }]},
    )
    _wait_header(s3, bucket, _MATCHED, expected, ctx)
    other = s3.head_object(Bucket=bucket, Key=_UNMATCHED).get("Expiration")
    assert other is None, f"an object outside the rule's prefix carried Expiration {other!r}"

    s3.put_object(Bucket=bucket, Key=_LATE, Body=f"rows for {_LATE}".encode())
    _wait_header(s3, bucket, _LATE, expected, ctx)

    s3.delete_bucket_lifecycle(Bucket=bucket)
    gone = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert gone == ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"), (
        f"reading the deleted lifecycle configuration answered {gone!r}"
    )
    _wait_header(s3, bucket, _MATCHED, None, ctx)
    _wait_header(s3, bucket, _LATE, None, ctx)
    body = s3.get_object(Bucket=bucket, Key=_MATCHED)["Body"].read()
    assert body == f"rows for {_MATCHED}".encode(), f"the object read back {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
