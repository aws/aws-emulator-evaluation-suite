"""s3-oc-put-replaces-the-single-rule-across-every-value."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags


CHECK = "s3-oc-put-replaces-the-single-rule-across-every-value"
GROUP = "ownership-controls-round-trip"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Successive PutBucketOwnershipControls calls replace the one rule each time, never accumulate:
    after each of four writes, the read (polled past eventual consistency) shows only that value.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-rep-")
    sequence = ("ObjectWriter", "BucketOwnerPreferred", "BucketOwnerEnforced", "ObjectWriter")
    observed = []
    for value in sequence:
        _set_ownership(s3, bucket, value)
        observed.append(_settled_rules(ctx, s3, bucket, value))
    assert len(observed) == len(sequence), f"expected {len(sequence)} reads, got {observed!r}"
    assert observed == [[v] for v in sequence], (
        f"each put must leave exactly the value it wrote; writes {sequence!r} read back {observed!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a bucket in the client's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    _create(ctx, s3, bucket, **create_kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _create(ctx, s3, bucket: str, **create_kwargs) -> dict:
    """CreateBucket with the region's location constraint; the caller owns the teardown."""
    kwargs = {"Bucket": bucket, **create_kwargs}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return s3.create_bucket(**kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Abort uploads, delete every version and delete marker, then the bucket; raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _rules(s3, bucket: str, **kwargs) -> list:
    """GetBucketOwnershipControls as the ordered list of ObjectOwnership values it carries."""
    resp = s3.get_bucket_ownership_controls(Bucket=bucket, **kwargs)
    return [r.get("ObjectOwnership") for r in resp["OwnershipControls"]["Rules"]]


def _settled_rules(ctx, s3, bucket: str, value: str) -> list:
    """The rules once a read shows exactly [value], or the last read at the deadline.

    Bucket configuration is eventually consistent, so a read may still show the previous write.
    """
    timeout_s = 60.0
    left = ctx.time_left()
    budget_s = timeout_s if left is None else max(1.0, min(timeout_s, left - 5.0))
    start = time.monotonic()
    stop = start + min(timeout_s, budget_s)
    while True:
        rules = _rules(s3, bucket)
        if rules == [value]:
            return rules
        if time.monotonic() >= stop:
            if budget_s < timeout_s:
                raise TimeoutError(
                    f"the check's time budget ran out after {time.monotonic() - start:.1f}s, before the "
                    f"{timeout_s}s wait for {value!r} ended (last read {rules!r}); not graded"
                )
            return rules
        time.sleep(2.0)


def _set_ownership(s3, bucket: str, value: str, **kwargs) -> dict:
    """PutBucketOwnershipControls with the one-rule document every valid write carries."""
    return s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": [{"ObjectOwnership": value}]}, **kwargs)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
