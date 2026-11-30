"""lifecycle-and-tags-filter-matches-objects-with-extra-tags."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'lifecycle-and-tags-filter-matches-objects-with-extra-tags'
GROUP = 'lifecycle-filters'
SERVICES = ['s3']

_DAYS = 3
_RULE = "env-and-tier"
_HEADER = re.compile(r'^expiry-date="(?P<date>[^"]+)", rule-id="(?P<rule>[^"]+)"$')


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lcextra-").lower()
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=item["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _stamp(s3, bucket: str, key: str):
    """(expiry, rule id) from HeadObject's x-amz-expiration, or None when no rule applies."""
    header = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
    if header is None:
        return None
    m = _HEADER.match(header)
    assert m, f'x-amz-expiration must read expiry-date="...", rule-id="..."; got {header!r}'
    return parsedate_to_datetime(m["date"]).astimezone(timezone.utc), m["rule"]


def _due(created: datetime) -> datetime:
    """Creation time plus the rule's days, rounded up to the next midnight UTC."""
    later = created.astimezone(timezone.utc) + timedelta(days=_DAYS)
    midnight = later.replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight if midnight == later else midnight + timedelta(days=1)


def _until(ctx, probe, want, what: str):
    """Poll ``probe`` until it returns ``want``; fail quoting the last answer."""
    deadline = time.monotonic() + max(30.0, min(300.0, (ctx.time_left() or 360.0) - 60.0))
    while True:
        seen = probe()
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r}, wanted {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A lifecycle filter of two tags applies to an object carrying both, extra tags or not, and
    to no object missing one or holding another value; retagging moves an object in or out.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": [{
            "ID": _RULE,
            "Status": "Enabled",
            "Filter": {"And": {"Tags": [{"Key": "env", "Value": "prod"},
                                        {"Key": "tier", "Value": "cold"}]}},
            "Expiration": {"Days": _DAYS},
        }]},
    )

    tagging = {
        "exact": "env=prod&tier=cold",
        "superset": "env=prod&tier=cold&owner=analytics&stage=raw",
        "other-value": "env=prod&tier=hot&owner=analytics",
        "missing-one": "env=prod&owner=analytics",
    }
    created = {}
    for key, tagset in tagging.items():
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode(), Tagging=tagset)
        created[key] = s3.head_object(Bucket=bucket, Key=key)["LastModified"]

    # A new lifecycle configuration takes a while to apply to object reads.
    _until(ctx, lambda: _stamp(s3, bucket, "exact"), (_due(created["exact"]), _RULE),
           "the object carrying exactly the two tags is not stamped")

    stamps = {key: _stamp(s3, bucket, key) for key in tagging}
    assert stamps == {
        "exact": (_due(created["exact"]), _RULE),
        "superset": (_due(created["superset"]), _RULE),
        "other-value": None,
        "missing-one": None,
    }, f"only objects holding both tags, extra tags or not, may be stamped; got {stamps!r}"

    s3.put_object_tagging(Bucket=bucket, Key="other-value", Tagging={"TagSet": [
        {"Key": "env", "Value": "prod"}, {"Key": "tier", "Value": "cold"},
        {"Key": "owner", "Value": "analytics"}]})
    s3.put_object_tagging(Bucket=bucket, Key="superset", Tagging={"TagSet": [
        {"Key": "env", "Value": "prod"}, {"Key": "owner", "Value": "analytics"},
        {"Key": "stage", "Value": "raw"}]})

    _until(ctx, lambda: _stamp(s3, bucket, "other-value"), (_due(created["other-value"]), _RULE),
           "an object retagged to hold both tags is not stamped")
    _until(ctx, lambda: _stamp(s3, bucket, "superset"), None,
           "an object retagged without one of the two tags is still stamped")

    after = {key: _stamp(s3, bucket, key) for key in tagging}
    assert after == {
        "exact": (_due(created["exact"]), _RULE),
        "superset": None,
        "other-value": (_due(created["other-value"]), _RULE),
        "missing-one": None,
    }, f"after retagging, the filter must follow each object's current tags; got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
