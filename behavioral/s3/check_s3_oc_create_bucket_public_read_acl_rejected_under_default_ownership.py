"""s3-oc-create-bucket-public-read-acl-rejected-under-default-ownership."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-create-bucket-public-read-acl-rejected-under-default-ownership"
GROUP = "ownership-create-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket ACL=public-read with no ownership header is InvalidBucketAclWithObjectOwnership.

    Omitting the header defaults to BucketOwnerEnforced, which is what refuses the ACL, not Block
    Public Access; the control creates the same name with ACL=private and reads back that default.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-oc-cbpub-")
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    code, message = _rejection(lambda: _create(ctx, s3, bucket, ACL="public-read"))
    assert code == "InvalidBucketAclWithObjectOwnership", (
        f"a public-read ACL on CreateBucket under the default ownership must be "
        f"InvalidBucketAclWithObjectOwnership; got {code!r}"
    )
    assert message == "Bucket cannot have ACLs set with ObjectOwnership's BucketOwnerEnforced setting", (
        f"InvalidBucketAclWithObjectOwnership must carry S3's own message; got {message!r}"
    )
    _create(ctx, s3, bucket, ACL="private")
    rules = _rules(s3, bucket)
    assert rules == ["BucketOwnerEnforced"], (
        f"positive control: ACL=private is owner-only and allowed; the bucket must default to "
        f"BucketOwnerEnforced; got {rules!r}"
    )


def _create(ctx, s3, bucket: str, **create_kwargs) -> dict:
    """CreateBucket with the region's location constraint; the caller owns the teardown."""
    kwargs = {"Bucket": bucket, **create_kwargs}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return s3.create_bucket(**kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Abort uploads, delete every version and delete marker, then the bucket; raise unless already gone."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
