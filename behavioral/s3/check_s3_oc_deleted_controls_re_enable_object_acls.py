"""s3-oc-deleted-controls-re-enable-object-acls."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-oc-deleted-controls-re-enable-object-acls"
GROUP = "ownership-controls-acl-semantics"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_NOT_FOUND_MSG = "The bucket ownership controls were not found"


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteBucketOwnershipControls both 404s the next Get and re-enables object ACLs.

    PutObjectAcl, refused under the default BucketOwnerEnforced rule, succeeds once the rule
    is gone, and GetObjectAcl then reports the grant it stores.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-oc-nf-")
    rules = _rules(s3, bucket)
    assert rules == ["BucketOwnerEnforced"], (
        f"positive control: the fresh bucket must carry its default rule before the delete; got {rules!r}"
    )

    key = "k"
    s3.put_object(Bucket=bucket, Key=key, Body=b"x")
    grant = 'uri="http://acs.amazonaws.com/groups/s3/LogDelivery"'
    before_code, before_message = _rejection(
        lambda: s3.put_object_acl(Bucket=bucket, Key=key, GrantRead=grant)
    )
    assert before_code == "AccessControlListNotSupported", (
        f"positive control: BucketOwnerEnforced must still refuse PutObjectAcl; got {before_code!r}"
    )
    assert before_message == "The bucket does not allow ACLs", (
        f"AccessControlListNotSupported must carry S3's own message; got {before_message!r}"
    )

    s3.delete_bucket_ownership_controls(Bucket=bucket)
    code, message = _rejection(lambda: s3.get_bucket_ownership_controls(Bucket=bucket))
    assert code == "OwnershipControlsNotFoundError", (
        f"a bucket whose ownership controls were deleted must answer OwnershipControlsNotFoundError; "
        f"got {code!r}"
    )
    assert message == _NOT_FOUND_MSG, (
        f"the not-found answer must carry the exact message {_NOT_FOUND_MSG!r}; got {message!r}"
    )

    s3.put_object_acl(Bucket=bucket, Key=key, GrantRead=grant)
    after_grants = _grants(s3.get_object_acl(Bucket=bucket, Key=key))
    assert ("group:LogDelivery", "READ") in after_grants, (
        f"with the controls deleted PutObjectAcl must be accepted and the grant stored; "
        f"GetObjectAcl reports {after_grants!r}"
    )


# ===== plumbing =====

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


def _rejection(fn) -> tuple:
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
