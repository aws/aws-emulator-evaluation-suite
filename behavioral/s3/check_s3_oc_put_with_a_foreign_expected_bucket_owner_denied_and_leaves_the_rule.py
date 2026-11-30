"""s3-oc-put-with-a-foreign-expected-bucket-owner-denied-and-leaves-the-rule."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-oc-put-with-a-foreign-expected-bucket-owner-denied-and-leaves-the-rule"
GROUP = "ownership-controls-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketOwnershipControls with a foreign ExpectedBucketOwner is AccessDenied and leaves
    the existing rule untouched; the owner's own id still lands.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-ebop-")
    mine = ctx.account
    foreign = "111122223333"
    exc = _client_error(lambda: _set_ownership(s3, bucket, "ObjectWriter", ExpectedBucketOwner=foreign))
    assert exc.response["Error"]["Code"] == "AccessDenied", (
        f"a put guarded by a foreign ExpectedBucketOwner must be AccessDenied; got "
        f"{exc.response['Error']['Code']!r}"
    )
    assert exc.response["Error"]["Message"] == "Access Denied", (
        f"the mismatch must carry the exact message 'Access Denied'; got "
        f"{exc.response['Error']['Message']!r}"
    )
    rules = _rules(s3, bucket)
    assert rules == ["BucketOwnerEnforced"], f"the denied put must not land; got {rules!r}"
    _set_ownership(s3, bucket, "ObjectWriter", ExpectedBucketOwner=mine)
    rules = _rules(s3, bucket)
    assert rules == ["ObjectWriter"], f"positive control: the owner's own id lands; got {rules!r}"


# ===== helpers =====

def _new_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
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
    """Abort uploads, delete every version and delete marker, then the bucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _client_error(fn) -> ClientError:
    """The ClientError fn() raises; raises AssertionError itself when the call SUCCEEDS.

    An emulator accepting what real AWS rejects is the strongest signal there is, so success is a
    failure with its own message rather than a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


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
