"""s3-oc-ownership-controls-on-a-missing-bucket-rejected-no-such-bucket."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-oc-ownership-controls-on-a-missing-bucket-rejected-no-such-bucket"
GROUP = "ownership-controls-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Get, Put and Delete of ownership controls on a missing bucket are all NoSuchBucket.

    Both that and OwnershipControlsNotFoundError are 404s; the control reads an existing bucket.
    """
    s3 = ctx.client("s3")
    present = _new_bucket(ctx, s3, "sim2real-oc-here-")
    missing = ctx.unique_name("sim2real-oc-gone-")
    errors = {
        "get": _rejection(lambda: s3.get_bucket_ownership_controls(Bucket=missing)),
        "put": _rejection(lambda: _set_ownership(s3, missing, "ObjectWriter")),
        "delete": _rejection(lambda: s3.delete_bucket_ownership_controls(Bucket=missing)),
    }
    codes = {op: err[0] for op, err in errors.items()}
    assert codes == {"get": "NoSuchBucket", "put": "NoSuchBucket", "delete": "NoSuchBucket"}, (
        f"every ownership-controls op on a missing bucket must be NoSuchBucket; got {codes!r}"
    )
    for op, (_, message) in errors.items():
        assert message == "The specified bucket does not exist", (
            f"{op}: NoSuchBucket must carry S3's own message; got {message!r}"
        )
    rules = _rules(s3, present)
    assert rules == ["BucketOwnerEnforced"], f"control: the existing bucket reads its rule; got {rules!r}"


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


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _rules(s3, bucket: str, **kwargs) -> list:
    """GetBucketOwnershipControls as the ordered list of ObjectOwnership values it carries."""
    resp = s3.get_bucket_ownership_controls(Bucket=bucket, **kwargs)
    return [r.get("ObjectOwnership") for r in resp["OwnershipControls"]["Rules"]]


def _set_ownership(s3, bucket: str, value: str, **kwargs) -> dict:
    """PutBucketOwnershipControls with the one-rule document every valid write carries."""
    return s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": [{"ObjectOwnership": value}]}, **kwargs)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
