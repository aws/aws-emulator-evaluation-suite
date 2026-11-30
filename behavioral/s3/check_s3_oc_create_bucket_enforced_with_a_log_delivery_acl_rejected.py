"""s3-oc-create-bucket-enforced-with-a-log-delivery-acl-rejected."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-create-bucket-enforced-with-a-log-delivery-acl-rejected"
GROUP = "ownership-create-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket ObjectOwnership=BucketOwnerEnforced with a LogDelivery ACL, canned or by grant header, is refused.

    Both ACL spellings, x-amz-acl and x-amz-grant-*, must hit the same refusal, and the control
    shows the identical ACL is legal once the header says ObjectWriter.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-oc-cbld-")
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    codes = {
        "canned": _error_code(lambda: _create(ctx, s3, bucket, ObjectOwnership="BucketOwnerEnforced",
                                              ACL="log-delivery-write")),
        "grant": _error_code(lambda: _create(ctx, s3, bucket, ObjectOwnership="BucketOwnerEnforced",
                                             GrantWrite='uri="http://acs.amazonaws.com/groups/s3/LogDelivery"')),
    }
    assert codes == {"canned": "InvalidBucketAclWithObjectOwnership",
                      "grant": "InvalidBucketAclWithObjectOwnership"}, (
        f"a LogDelivery ACL beside BucketOwnerEnforced must be InvalidBucketAclWithObjectOwnership in "
        f"both spellings; got {codes!r}"
    )
    _create(ctx, s3, bucket, ObjectOwnership="ObjectWriter", ACL="log-delivery-write")
    grants = _grants(s3.get_bucket_acl(Bucket=bucket))
    assert ("group:LogDelivery", "WRITE") in grants, (
        f"positive control: under ObjectWriter the same canned ACL is stored; got {grants!r}"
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS.

    An emulator accepting what real AWS rejects is the strongest signal there is, so success is a
    failure with its own message rather than a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _grants(acl: dict) -> list:
    """An ACL's grants as sorted (grantee, permission) pairs; the bucket owner reads as "owner".

    The canonical id is account-specific, so it is compared against the ACL's own Owner rather than
    written into the check.
    """
    owner = acl["Owner"]["ID"]
    out = []
    for g in acl.get("Grants") or []:
        grantee = g["Grantee"]
        if grantee.get("Type") == "CanonicalUser":
            who = "owner" if grantee.get("ID") == owner else "other:" + str(grantee.get("ID"))
        else:
            who = "group:" + str(grantee.get("URI", "")).rsplit("/", 1)[-1]
        out.append((who, g["Permission"]))
    return sorted(out)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
