"""s3-oc-create-bucket-unknown-object-ownership-rejected-invalid-argument."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-oc-create-bucket-unknown-object-ownership-rejected-invalid-argument"
GROUP = "ownership-create-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_OWNERSHIP_MSG = 'Invalid x-amz-object-ownership header: BucketOwnerOnly'


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket with an unknown x-amz-object-ownership is InvalidArgument and creates nothing.

    Creating the same name with a valid value right after proves no half-created bucket remained.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-oc-cbenum-")
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    code, message = _error(lambda: _create(ctx, s3, bucket, ObjectOwnership="BucketOwnerOnly"))
    assert code == "InvalidArgument", (
        f"an unknown x-amz-object-ownership header on CreateBucket must be InvalidArgument; got {code!r}"
    )
    assert message == _OWNERSHIP_MSG, (
        f"the InvalidArgument refusal must carry the exact message {_OWNERSHIP_MSG!r}; "
        f"got {message!r}"
    )
    _create(ctx, s3, bucket, ObjectOwnership="ObjectWriter")
    rules = _rules(s3, bucket)
    assert rules == ["ObjectWriter"], (
        f"positive control: the same name created with a valid value must carry it; got {rules!r}"
    )


def _create(ctx, s3, bucket: str, **create_kwargs) -> dict:
    """CreateBucket with the region's location constraint; the caller owns the teardown."""
    kwargs = {"Bucket": bucket, **create_kwargs}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return s3.create_bucket(**kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Abort uploads, delete every version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


def _rules(s3, bucket: str, **kwargs) -> list:
    """GetBucketOwnershipControls as the ordered list of ObjectOwnership values it carries."""
    resp = s3.get_bucket_ownership_controls(Bucket=bucket, **kwargs)
    return [r.get("ObjectOwnership") for r in resp["OwnershipControls"]["Rules"]]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
