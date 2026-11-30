"""object-acl-set-on-one-version-leaves-sibling-versions-unchanged."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-acl-set-on-one-version-leaves-sibling-versions-unchanged"
GROUP = "version-acl"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _grants(s3, bucket: str, version_id: str | None = None) -> list[tuple[str, str]]:
    """The version's grants, the object owner's canonical id shown as ``owner``."""
    kwargs = {"Bucket": bucket, "Key": _KEY}
    if version_id is not None:
        kwargs["VersionId"] = version_id
    acl = s3.get_object_acl(**kwargs)
    owner = acl["Owner"]["ID"]
    return sorted(
        ("owner" if g["Grantee"].get("ID") == owner else g["Grantee"]["Type"], g["Permission"])
        for g in acl["Grants"]
    )


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An object ACL belongs to one version: a grant set on the older version leaves the current
    one unchanged, and a versionless PutObjectAcl changes only the current version.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectAcl.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-veracl")[:63].lower()
    params = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"first entry")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"second entry")["VersionId"]
    assert first != second, "two writes to a versioned bucket returned the same version id"

    owner = s3.get_bucket_acl(Bucket=bucket)["Owner"]["ID"]
    owner_only = [("owner", "FULL_CONTROL")]
    assert _grants(s3, bucket, first) == owner_only, (
        f"the first version starts with grants {_grants(s3, bucket, first)!r}"
    )

    s3.put_object_acl(
        Bucket=bucket,
        Key=_KEY,
        VersionId=first,
        GrantFullControl=f'id="{owner}"',
        GrantReadACP=f'id="{owner}"',
    )
    widened = [("owner", "FULL_CONTROL"), ("owner", "READ_ACP")]
    assert _grants(s3, bucket, first) == widened, (
        f"the first version's grants after its own PutObjectAcl are {_grants(s3, bucket, first)!r}"
    )
    assert _grants(s3, bucket, second) == owner_only, (
        f"a grant on the first version changed the second: {_grants(s3, bucket, second)!r}"
    )
    assert _grants(s3, bucket) == owner_only, (
        f"a versionless read of the current version gives {_grants(s3, bucket)!r}"
    )

    s3.put_object_acl(
        Bucket=bucket, Key=_KEY, GrantFullControl=f'id="{owner}"', GrantRead=f'id="{owner}"'
    )
    current = [("owner", "FULL_CONTROL"), ("owner", "READ")]
    assert _grants(s3, bucket, second) == current, (
        f"a versionless PutObjectAcl left the current version with {_grants(s3, bucket, second)!r}"
    )
    assert _grants(s3, bucket, first) == widened, (
        f"a versionless PutObjectAcl changed the older version to {_grants(s3, bucket, first)!r}"
    )

    bodies = {
        v: s3.get_object(Bucket=bucket, Key=_KEY, VersionId=v)["Body"].read()
        for v in (first, second)
    }
    assert bodies == {first: b"first entry", second: b"second entry"}, (
        f"ACL changes altered the version bodies: {sorted(bodies.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
