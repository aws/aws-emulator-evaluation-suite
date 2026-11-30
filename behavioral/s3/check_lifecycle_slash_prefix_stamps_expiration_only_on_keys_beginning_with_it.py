"""lifecycle-slash-prefix-stamps-expiration-only-on-keys-beginning-with-it."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-slash-prefix-stamps-expiration-only-on-keys-beginning-with-it"
GROUP = "lifecycle-filter"
SERVICES = ["s3"]

_PREFIX = "archive/"
_RULE_ID = "expire-archive-folder"
_DAYS = 3
_INSIDE = ["archive/a.txt", "archive/nested/deep/b.bin", "archive/"]
# Near misses: shorter than the prefix, different case, the prefix not at the start, a sibling.
_OUTSIDE = ["archive", "Archive/c.txt", "old/archive/d.txt", "archive-2/e.txt"]
_HEADER = re.compile(r'^expiry-date="([^"]+)", rule-id="([^"]+)"$')


def _wait_budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 30.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _parse(header):
    if header is None:
        return None
    m = _HEADER.match(header)
    assert m, f"x-amz-expiration {header!r} is not expiry-date=\"...\", rule-id=\"...\""
    return m.group(1), m.group(2)


def _expected_date(last_modified: dt.datetime, days: int) -> str:
    # The expiry is creation time plus Days, rounded up to the next midnight UTC.
    day = last_modified.astimezone(dt.timezone.utc).date() + dt.timedelta(days=days + 1)
    return day.strftime("%a, %d %b %Y 00:00:00 GMT")


def _stamped(s3, bucket: str, key: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        head = s3.head_object(Bucket=bucket, Key=key)
        if head.get("Expiration") is not None or time.monotonic() > deadline:
            return head
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A lifecycle rule filtered by a slash-terminated prefix stamps x-amz-expiration on every key
    that begins with it and on no key that does not: case, position and a shorter key all miss.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcpfx-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": [{
            "ID": _RULE_ID, "Status": "Enabled", "Filter": {"Prefix": _PREFIX},
            "Expiration": {"Days": _DAYS},
        }]},
    )
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [(r["ID"], r["Filter"].get("Prefix")) for r in rules] == [(_RULE_ID, _PREFIX)], (
        f"GetBucketLifecycleConfiguration returned {rules!r}"
    )

    budget = _wait_budget(ctx, 120.0)
    for key in _INSIDE:
        s3.put_object(Bucket=bucket, Key=key, Body=f"inside {key}".encode())
        head = _stamped(s3, bucket, key, budget)
        got = _parse(head.get("Expiration"))
        want = (_expected_date(head["LastModified"], _DAYS), _RULE_ID)
        assert got == want, f"HeadObject on {key!r} reports expiration {got!r}, expected {want!r}"

    for key in _OUTSIDE:
        put = s3.put_object(Bucket=bucket, Key=key, Body=f"outside {key}".encode())
        assert put.get("Expiration") is None, (
            f"PutObject of {key!r}, which does not begin with {_PREFIX!r}, carried expiration "
            f"{put.get('Expiration')!r}"
        )
        head = s3.head_object(Bucket=bucket, Key=key)
        assert head.get("Expiration") is None, (
            f"HeadObject on {key!r}, which does not begin with {_PREFIX!r}, carried expiration "
            f"{head.get('Expiration')!r}"
        )

    listed = sorted(
        o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
    )
    assert listed == sorted(_INSIDE + _OUTSIDE), f"bucket lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
