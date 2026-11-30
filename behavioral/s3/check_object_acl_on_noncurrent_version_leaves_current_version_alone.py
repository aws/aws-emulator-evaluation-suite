"""object-acl-on-noncurrent-version-leaves-current-version-alone."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-acl-on-noncurrent-version-leaves-current-version-alone"
GROUP = "object-acl-versions"
SERVICES = ["s3"]

_KEY = "reports/summary.txt"


def _grant_pairs(acl: dict) -> set:
    """The (grantee canonical id, permission) pairs of a GetObjectAcl answer."""
    return {(g["Grantee"].get("ID"), g["Permission"]) for g in acl["Grants"]}


def _purge_and_remove(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                left = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if left:
                    raise AssertionError(f"DeleteObjects kept {len(left)} version(s): {left[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object ACL is held per version: PutObjectAcl with a versionId changes only that version,
    while the current version, and a versionless ACL read, keep the ACL they were written with.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectAcl.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-acl-ver-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _purge_and_remove(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"first draft")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"second draft")["VersionId"]
    assert first != second, f"two writes to a versioned key returned one version id ({first!r} twice)"

    owner = s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=first)["Owner"]["ID"]
    full = {(owner, "FULL_CONTROL")}
    for vid in (first, second):
        initial = _grant_pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=vid))
        assert initial == full, f"a freshly written version holds grants {initial!r}, expected {full!r}"

    s3.put_object_acl(
        Bucket=bucket, Key=_KEY, VersionId=first,
        GrantFullControl=f'id="{owner}"', GrantReadACP=f'id="{owner}"',
    )
    widened = full | {(owner, "READ_ACP")}

    old = _grant_pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=first))
    assert old == widened, f"the version the ACL was put on holds {old!r}, expected {widened!r}"

    current = _grant_pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=second))
    assert current == full, (
        f"the current version's ACL changed to {current!r} after a PutObjectAcl on another version"
    )
    versionless = _grant_pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert versionless == full, f"a versionless ACL read gave {versionless!r}, expected {full!r}"

    # A versionless PutObjectAcl targets the current version only; the older one keeps its grants.
    s3.put_object_acl(Bucket=bucket, Key=_KEY, ACL="private")
    after_private = _grant_pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=first))
    assert after_private == widened, (
        f"a versionless PutObjectAcl rewrote the older version's grants to {after_private!r}"
    )

    body = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=first)["Body"].read()
    assert body == b"first draft", f"the older version's content read back as {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
