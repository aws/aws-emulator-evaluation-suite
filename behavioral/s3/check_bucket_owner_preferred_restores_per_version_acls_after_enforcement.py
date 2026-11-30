"""bucket-owner-preferred-restores-per-version-acls-after-enforcement."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-owner-preferred-restores-per-version-acls-after-enforcement"
GROUP = "ownership-acl-restore"
SERVICES = ["s3"]

_LOG_DELIVERY = "http://acs.amazonaws.com/groups/s3/LogDelivery"
_TAG = {"TagSet": [{"Key": "sim2real", "Value": "ownership-acl-restore"}]}


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; only NoSuchBucket is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _summary(acl: dict, owner_id: str) -> list:
    """Sorted (grantee, permission) pairs, the bucket owner shown as 'owner' and groups by name."""
    out = []
    for grant in acl["Grants"]:
        who = grant["Grantee"]
        if who.get("Type") == "CanonicalUser":
            label = "owner" if who.get("ID") == owner_id else "other-canonical-user"
        elif who.get("Type") == "Group":
            label = "group:" + who.get("URI", "").rsplit("/", 1)[-1]
        else:
            label = str(who.get("Type"))
        out.append((label, grant["Permission"]))
    return sorted(out)


def _set_ownership(s3, bucket: str, value: str) -> None:
    s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": [{"ObjectOwnership": value}]})
    got = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert got == [{"ObjectOwnership": value}], f"ownership controls read back as {got!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Moving from BucketOwnerEnforced back to BucketOwnerPreferred restores each object version's
    stored ACL, while a version written during enforcement keeps only the owner's full control.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ocver-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    # us-east-1 is the one region that refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging=_TAG)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    owner_id = s3.get_bucket_acl(Bucket=bucket)["Owner"]["ID"]

    key = "report.csv"
    first = s3.put_object(Bucket=bucket, Key=key, Body=b"first", GrantRead=f'uri="{_LOG_DELIVERY}"')
    v1 = first["VersionId"]
    stored = _summary(s3.get_object_acl(Bucket=bucket, Key=key, VersionId=v1), owner_id)
    assert stored == [("group:LogDelivery", "READ")], (
        f"the first version must store exactly the explicit LogDelivery READ grant; got {stored!r}")

    _set_ownership(s3, bucket, "BucketOwnerEnforced")
    masked = _summary(s3.get_object_acl(Bucket=bucket, Key=key, VersionId=v1), owner_id)
    assert masked == [("owner", "FULL_CONTROL")], (
        f"with ACLs disabled the first version must report only the owner's FULL_CONTROL; got {masked!r}")

    v2 = s3.put_object(Bucket=bucket, Key=key, Body=b"second")["VersionId"]
    assert v2 != v1, "the write during enforcement must create a new version"

    _set_ownership(s3, bucket, "BucketOwnerPreferred")
    restored = _summary(s3.get_object_acl(Bucket=bucket, Key=key, VersionId=v1), owner_id)
    assert restored == stored, (
        f"re-enabling ACLs must restore the first version's grant {stored!r}; got {restored!r}")
    later = s3.get_object_acl(Bucket=bucket, Key=key, VersionId=v2)
    assert later["Owner"]["ID"] == owner_id, "the version written during enforcement must be owned by the bucket owner"
    later_grants = _summary(later, owner_id)
    assert later_grants == [("owner", "FULL_CONTROL")], (
        f"the version written during enforcement must keep only the owner's FULL_CONTROL; got {later_grants!r}")

    current = s3.get_object(Bucket=bucket, Key=key)
    assert current["VersionId"] == v2 and current["Body"].read() == b"second", (
        f"the current version must be the later write; got version shape len={len(current['VersionId'])}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
