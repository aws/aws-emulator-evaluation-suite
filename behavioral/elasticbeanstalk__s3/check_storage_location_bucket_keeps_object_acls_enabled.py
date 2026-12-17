"""storage-location-bucket-keeps-object-acls-enabled."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "storage-location-bucket-keeps-object-acls-enabled"
GROUP = "storage-bucket"
SERVICES = ["elasticbeanstalk", "s3"]


def _grant_set(acl: dict) -> set:
    """The (grantee canonical id, permission) pairs of an object ACL."""
    return {(g["Grantee"].get("ID"), g["Permission"]) for g in acl["Grants"]}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """The Elastic Beanstalk storage bucket keeps ACLs enabled: its object ownership is not
    BucketOwnerEnforced, and an object in it stores an explicit ACL grant that reads back.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.S3.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")

    bucket = eb.create_storage_location()["S3Bucket"]
    wanted = f"elasticbeanstalk-{ctx.region}-{ctx.account}"
    assert bucket == wanted, f"CreateStorageLocation named {bucket!r}, expected {wanted!r}"

    controls = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    ownership = [r["ObjectOwnership"] for r in controls]
    assert ownership and "BucketOwnerEnforced" not in ownership, (
        f"storage bucket ObjectOwnership rules are {ownership!r}, expected ACLs enabled "
        f"(no BucketOwnerEnforced rule)"
    )

    key = f"{ctx.unique_name('sim2real-xsvc-acl-')}/bundle.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"acl probe")
    ctx.on_cleanup(lambda k=key: s3.delete_object(Bucket=bucket, Key=k))

    before = s3.get_object_acl(Bucket=bucket, Key=key)
    owner = before["Owner"]["ID"]
    assert len(owner) == 64 and all(c in "0123456789abcdef" for c in owner), (
        f"object owner canonical id has an unexpected shape (length {len(owner)})"
    )
    assert _grant_set(before) == {(owner, "FULL_CONTROL")}, (
        f"a new object's ACL holds {len(before['Grants'])} grant(s) "
        f"{sorted(p for _, p in _grant_set(before))!r}, expected the owner's FULL_CONTROL alone"
    )

    s3.put_object_acl(
        Bucket=bucket,
        Key=key,
        AccessControlPolicy={
            "Owner": {"ID": owner},
            "Grants": [
                {"Grantee": {"Type": "CanonicalUser", "ID": owner}, "Permission": "FULL_CONTROL"},
                {"Grantee": {"Type": "CanonicalUser", "ID": owner}, "Permission": "READ_ACP"},
            ],
        },
    )
    after = s3.get_object_acl(Bucket=bucket, Key=key)
    assert _grant_set(after) == {(owner, "FULL_CONTROL"), (owner, "READ_ACP")}, (
        f"after PutObjectAcl the ACL holds permissions "
        f"{sorted(p for _, p in _grant_set(after))!r}, expected FULL_CONTROL and READ_ACP"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
