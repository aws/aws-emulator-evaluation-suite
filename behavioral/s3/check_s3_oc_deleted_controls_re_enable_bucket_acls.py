"""s3-oc-deleted-controls-re-enable-bucket-acls."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-oc-deleted-controls-re-enable-bucket-acls"
GROUP = "ownership-controls-acl-semantics"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting ownership controls re-enables ACLs: a refused log-delivery ACL is then stored.

    The delete's effect is observed on PutBucketAcl/GetBucketAcl against the earlier refusal.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-reacl-")
    code, message = _rejection(lambda: s3.put_bucket_acl(Bucket=bucket, ACL="log-delivery-write"))
    assert code == "AccessControlListNotSupported", (
        f"under the default BucketOwnerEnforced a log-delivery-write bucket ACL must be refused with "
        f"AccessControlListNotSupported; got {code!r}"
    )
    assert message == "The bucket does not allow ACLs", (
        f"AccessControlListNotSupported must carry S3's own message; got {message!r}"
    )
    s3.delete_bucket_ownership_controls(Bucket=bucket)
    s3.put_bucket_acl(Bucket=bucket, ACL="log-delivery-write")
    grants = _grants(s3.get_bucket_acl(Bucket=bucket))
    want = [("group:LogDelivery", "READ_ACP"), ("group:LogDelivery", "WRITE"), ("owner", "FULL_CONTROL")]
    assert grants == want, (
        f"with the controls deleted the canned log-delivery-write ACL must be stored as {want!r}; "
        f"GetBucketAcl reports {grants!r}"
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


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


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
