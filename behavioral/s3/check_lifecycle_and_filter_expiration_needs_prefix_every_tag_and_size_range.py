"""lifecycle-and-filter-expiration-needs-prefix-every-tag-and-size-range."""
from __future__ import annotations

import datetime
import email.utils
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-and-filter-expiration-needs-prefix-every-tag-and-size-range"
GROUP = "lifecycle-filters"
SERVICES = ["s3"]

_RULE_ID = "and-of-four"
_DAYS = 3
_RULE = {
    "ID": _RULE_ID,
    "Status": "Enabled",
    "Filter": {
        "And": {
            "Prefix": "batch/",
            "Tags": [{"Key": "team", "Value": "red"}, {"Key": "stage", "Value": "raw"}],
            "ObjectSizeGreaterThan": 8,
            "ObjectSizeLessThan": 64,
        }
    },
    "Expiration": {"Days": _DAYS},
}

_HEADER = re.compile(r'^expiry-date="([^"]+)", rule-id="([^"]+)"$')


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lcand-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, name: str) -> None:
    """Delete every object version and then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _seconds(ctx, floor: float) -> float:
    """A wait bound inside the check's remaining time, keeping room for teardown."""
    left = ctx.time_left()
    if left is None:
        return max(floor, 240.0)
    return max(floor, left - 60.0)


def _stored_rules(s3, bucket: str):
    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return None
        raise


def _stamp(s3, bucket: str, key: str):
    """(expiry, rule id) from HeadObject's x-amz-expiration, or None when no rule applies."""
    head = s3.head_object(Bucket=bucket, Key=key)
    raw = head.get("Expiration")
    if raw is None:
        return head, None
    m = _HEADER.match(raw)
    assert m, f"x-amz-expiration on {key!r} is not in the documented form: {raw!r}"
    when = email.utils.parsedate_to_datetime(m.group(1)).astimezone(datetime.timezone.utc)
    return head, (when, m.group(2))


def _due(last_modified, days: int):
    """Creation plus the rule's days, rounded up to the next midnight UTC."""
    t = last_modified.astimezone(datetime.timezone.utc) + datetime.timedelta(days=days)
    midnight = t.replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight if midnight == t else midnight + datetime.timedelta(days=1)


def _put(s3, bucket: str, key: str, size: int, tagging: str) -> None:
    s3.put_object(Bucket=bucket, Key=key, Body=b"q" * size, Tagging=tagging)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A lifecycle And filter of a prefix, two tags and a size range applies only to objects that
    meet every predicate: HeadObject reports the rule's expiry on those, extra tags do not matter,
    and an object missing any one predicate carries no x-amz-expiration.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [_RULE]})

    deadline = time.monotonic() + _seconds(ctx, 30.0)
    stored = None
    while time.monotonic() < deadline:
        stored = _stored_rules(s3, bucket)
        if stored and [r["ID"] for r in stored] == [_RULE_ID]:
            break
        time.sleep(2)
    assert stored and [r["ID"] for r in stored] == [_RULE_ID], f"lifecycle rules read back as {stored!r}"
    assert stored[0]["Filter"]["And"]["ObjectSizeGreaterThan"] == 8, f"stored filter {stored[0]!r}"
    assert stored[0]["Filter"]["And"]["ObjectSizeLessThan"] == 64, f"stored filter {stored[0]!r}"

    # The expiration an object carries is decided when it is written, and the evaluator may hold
    # a new configuration later than GET returns it: write fresh matching objects until one is
    # stamped, so the absences below are measured against a configuration known to be in force.
    deadline = time.monotonic() + _seconds(ctx, 30.0)
    n, got = 0, None
    while time.monotonic() < deadline:
        n += 1
        key = f"batch/ready-{n:03d}"
        _put(s3, bucket, key, 16, "team=red&stage=raw")
        _, got = _stamp(s3, bucket, key)
        if got is not None:
            break
        time.sleep(2)
    assert got is not None and got[1] == _RULE_ID, (
        f"no fully matching object was stamped by {_RULE_ID!r} after {n} writes; last {got!r}"
    )

    _put(s3, bucket, "batch/match", 16, "team=red&stage=raw")
    _put(s3, bucket, "batch/extra-tag", 16, "team=red&stage=raw&owner=ops")
    _put(s3, bucket, "batch/one-tag", 16, "team=red")
    _put(s3, bucket, "batch/other-value", 16, "team=red&stage=cooked")
    _put(s3, bucket, "elsewhere/match", 16, "team=red&stage=raw")
    _put(s3, bucket, "batch/too-small", 4, "team=red&stage=raw")
    _put(s3, bucket, "batch/too-large", 100, "team=red&stage=raw")

    for key in ("batch/match", "batch/extra-tag"):
        head, got = _stamp(s3, bucket, key)
        want = (_due(head["LastModified"], _DAYS), _RULE_ID)
        assert got == want, f"{key!r} meets every predicate; expected expiration {want!r}, got {got!r}"

    misses = {
        "batch/one-tag": "lacks the stage tag",
        "batch/other-value": "has stage=cooked, not stage=raw",
        "elsewhere/match": "is outside the batch/ prefix",
        "batch/too-small": "is 4 bytes, not above 8",
        "batch/too-large": "is 100 bytes, not below 64",
    }
    stamped = {}
    for key in misses:
        head, got = _stamp(s3, bucket, key)
        if got is not None:
            stamped[key] = head.get("Expiration")
    assert stamped == {}, (
        "objects failing one And predicate carry x-amz-expiration: "
        + "; ".join(f"{k} ({misses[k]}): {v!r}" for k, v in stamped.items())
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
