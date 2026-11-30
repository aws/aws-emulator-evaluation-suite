"""put-object-acl-with-version-id-changes-only-that-version."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-acl-with-version-id-changes-only-that-version"
GROUP = "object-acl"
SERVICES = ["s3"]

_KEY = "contracts/terms.txt"


def _absent_ok(fn, *codes: str) -> None:
    """Issue one delete; S3's own not-found codes mean it is already gone, anything else raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _purge(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket."""
    try:
        pages = list(s3.get_paginator("list_object_versions").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            _absent_ok(lambda k=v["Key"], vid=v["VersionId"]: s3.delete_object(
                Bucket=bucket, Key=k, VersionId=vid), "NoSuchKey", "NoSuchVersion")
    _absent_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")


def _held(acl: dict) -> list:
    """Sorted permissions in ``acl``, those of the object owner bare and any other's prefixed."""
    owner_id = acl["Owner"]["ID"]
    return sorted(
        g["Permission"] if g["Grantee"].get("ID") == owner_id else "other:" + g["Permission"]
        for g in acl["Grants"]
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a versioned bucket, PutObjectAcl with a VersionId rewrites that version's ACL alone; the
    current version keeps its ACL, and a versionless PutObjectAcl then touches only the current one.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectAcl.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-aclver-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _purge(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    older = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"terms v1\n")["VersionId"]
    newer = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"terms v2\n")["VersionId"]
    assert older != newer, "two writes to one key in a versioned bucket returned the same VersionId"

    owner_id = s3.get_object_acl(Bucket=bucket, Key=_KEY)["Owner"]["ID"]
    s3.put_object_acl(Bucket=bucket, Key=_KEY, VersionId=older, GrantRead=f"id={owner_id}")

    old_acl = _held(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=older))
    assert old_acl == ["READ"], f"the addressed older version should hold only READ; got {old_acl!r}"
    new_acl = _held(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=newer))
    assert new_acl == ["FULL_CONTROL"], (
        f"the current version's ACL changed when only the older version was addressed: {new_acl!r}"
    )
    current = _held(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert current == ["FULL_CONTROL"], f"a versionless read should show the current version's ACL; got {current!r}"

    s3.put_object_acl(Bucket=bucket, Key=_KEY, GrantReadACP=f"id={owner_id}")
    new_after = _held(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=newer))
    assert new_after == ["READ_ACP"], f"a versionless PutObjectAcl should rewrite the current version; got {new_after!r}"
    old_after = _held(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=older))
    assert old_after == ["READ"], f"a versionless PutObjectAcl reached the older version too: {old_after!r}"

    body = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=older)["Body"].read()
    assert body == b"terms v1\n", f"the older version's bytes changed to {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
