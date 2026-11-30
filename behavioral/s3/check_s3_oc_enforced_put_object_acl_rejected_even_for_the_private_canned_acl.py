"""s3-oc-enforced-put-object-acl-rejected-even-for-the-private-canned-acl."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-enforced-put-object-acl-rejected-even-for-the-private-canned-acl"
GROUP = "ownership-enforced-object-acls"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under BucketOwnerEnforced, PutObjectAcl is refused for every owner-only canned ACL even
    though PutObject silently accepts the same header value, and the object's ACL stays owner-only
    throughout.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-poacl-")
    s3.put_object(Bucket=bucket, Key="k", Body=b"x", ACL="private")
    baseline = _grants(s3.get_object_acl(Bucket=bucket, Key="k"))
    assert baseline == [("owner", "FULL_CONTROL")], (
        f"PutObject ACL=private must be a no-op on an ACL-disabled bucket; got {baseline!r}"
    )
    canned = ("private", "bucket-owner-full-control", "bucket-owner-read")
    results = {acl: _error(lambda a=acl: s3.put_object_acl(Bucket=bucket, Key="k", ACL=a))
               for acl in canned}
    assert results == {acl: ("AccessControlListNotSupported", "The bucket does not allow ACLs")
                        for acl in canned}, (
        f"PutObjectAcl on an ACL-disabled bucket must be AccessControlListNotSupported with S3's own "
        f"message for every owner-only canned ACL, while the same header values are accepted on "
        f"PutObject; got {results!r}"
    )
    grants = _grants(s3.get_object_acl(Bucket=bucket, Key="k"))
    assert grants == baseline, (
        f"the refused PutObjectAcl calls must leave the object ACL owner-only; {baseline!r} -> {grants!r}"
    )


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
    """Abort uploads, delete every version and delete marker, then the bucket; raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    from botocore.exceptions import ClientError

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
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS.

    An emulator accepting what real AWS rejects is the strongest signal there is, so success is a
    failure with its own message rather than a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS rejects it; it returned {result!r}")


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
