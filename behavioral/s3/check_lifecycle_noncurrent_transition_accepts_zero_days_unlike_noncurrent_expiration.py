"""lifecycle-noncurrent-transition-accepts-zero-days-unlike-noncurrent-expiration."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-noncurrent-transition-accepts-zero-days-unlike-noncurrent-expiration"
GROUP = "lifecycle"
SERVICES = ["s3"]

_CLASSES = ("STANDARD_IA", "INTELLIGENT_TIERING", "GLACIER_IR", "GLACIER", "DEEP_ARCHIVE")


def _gone(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every version and marker, then the bucket; a missing bucket is already gone."""
    def purge() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)

    _gone(purge, "NoSuchBucket")


def _refusal(fn) -> tuple[str, str]:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _rules_by_id(ctx, s3, bucket: str, want: set[str]) -> dict:
    """The stored rules keyed by ID, read until every wanted ID is present or the time is up."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(5.0, min(60.0, (left if left is not None else 60.0) - 30.0))
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
            got = {r["ID"]: r for r in rules}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            got = {}
        if want <= set(got) or time.monotonic() >= deadline:
            return got
        time.sleep(2)


def _transition_rule(cls: str) -> dict:
    return {
        "ID": f"nc-zero-{cls.lower()}",
        "Status": "Enabled",
        "Filter": {"Prefix": f"{cls.lower()}/"},
        "NoncurrentVersionTransitions": [{"NoncurrentDays": 0, "StorageClass": cls}],
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """NoncurrentDays=0 is legal in a NoncurrentVersionTransition to each transition class and reads
    back as 0, while the same zero in a NoncurrentVersionExpiration is refused and stores nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ncz-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    expiry = {
        "ID": "nc-zero-expiry",
        "Status": "Enabled",
        "Filter": {"Prefix": "expiry/"},
        "NoncurrentVersionExpiration": {"NoncurrentDays": 0},
    }
    refused = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [expiry]}))
    assert refused == (
        "InvalidArgument",
        "'NoncurrentDays' for NoncurrentVersionExpiration action must be a positive integer",
    ), f"a zero-day NoncurrentVersionExpiration answered {refused!r}"
    absent = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert absent == ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"), (
        f"after the refused configuration the bucket read back {absent!r}"
    )

    rules = [_transition_rule(cls) for cls in _CLASSES]
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": rules})
    want = {r["ID"] for r in rules}
    stored = _rules_by_id(ctx, s3, bucket, want)
    assert set(stored) == want, f"stored rule ids {sorted(stored)!r}, expected {sorted(want)!r}"
    for cls in _CLASSES:
        got = stored[f"nc-zero-{cls.lower()}"]
        assert got.get("NoncurrentVersionTransitions") == [
            {"NoncurrentDays": 0, "StorageClass": cls}
        ], f"{cls} rule stored its transitions as {got.get('NoncurrentVersionTransitions')!r}"
        assert got.get("Filter") == {"Prefix": f"{cls.lower()}/"}, (
            f"{cls} rule stored its filter as {got.get('Filter')!r}"
        )
        assert got.get("Status") == "Enabled", f"{cls} rule stored status {got.get('Status')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
