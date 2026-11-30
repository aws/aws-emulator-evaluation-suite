"""s3-oc-get-on-a-missing-bucket-is-not-shortcircuited-by-a-foreign-expected-bucket-owner."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-get-on-a-missing-bucket-is-not-shortcircuited-by-a-foreign-expected-bucket-owner"
GROUP = "ownership-controls-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetBucketOwnershipControls on a bucket that was never created is NoSuchBucket even when
    ExpectedBucketOwner names a foreign account: the existence check is not short-circuited by
    the owner guard, so the error never depends on which account id the caller guessed.
    """
    s3 = ctx.client("s3")
    mine = ctx.account
    foreign = "111122223333"
    missing = ctx.unique_name("sim2real-oc-ebo-missing-")

    for owner in (foreign, mine):
        code, message = _rejection(
            lambda owner=owner: s3.get_bucket_ownership_controls(
                Bucket=missing, ExpectedBucketOwner=owner
            )
        )
        assert code == "NoSuchBucket", (
            f"a bucket that was never created must be NoSuchBucket regardless of "
            f"ExpectedBucketOwner={owner!r}; got {code!r}"
        )
        assert message == "The specified bucket does not exist", (
            f"NoSuchBucket must carry S3's own message for ExpectedBucketOwner={owner!r}; "
            f"got {message!r}"
        )

    bucket = _new_bucket(ctx, s3, "sim2real-oc-ebo-")
    rules = _rules(s3, bucket, ExpectedBucketOwner=mine)
    assert rules == ["BucketOwnerEnforced"], (
        f"positive control: once the bucket exists, the owner's own account id reads its rule; "
        f"got {rules!r}"
    )


# ===== helpers (self-contained) =====

def _new_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a bucket in the account's region, tag it and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    _create(ctx, s3, bucket, **create_kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
    """Abort uploads, delete every version and delete marker, then the bucket; raise on any
    failure but the bucket already being gone."""
    s3 = ctx.client("s3")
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
    s3.delete_bucket(Bucket=bucket)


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
