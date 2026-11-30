"""bucket-created-without-access-settings-is-private-to-its-owner."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-created-without-access-settings-is-private-to-its-owner"
GROUP = "access-defaults"
SERVICES = ["s3"]

_PAB_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call returns; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal; it returned {out!r}")


def _grants(acl: dict) -> list[tuple]:
    """Each grant as (grantee type, grantee id or URI, permission), sorted."""
    return sorted(
        (g["Grantee"].get("Type"), g["Grantee"].get("ID") or g["Grantee"].get("URI"),
         g["Permission"])
        for g in acl["Grants"]
    )


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A bucket created with no access settings is private: only its owner is granted, every
    Block Public Access flag is on, there is no policy, ACLs are disabled, and its objects
    inherit an owner-only ACL while a public-read upload is refused and writes nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-privdef-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # The caller's canonical id comes from ListBuckets, independent of the ACL it is compared to.
    mine = s3.list_buckets(Prefix=bucket, MaxBuckets=1)
    assert [b["Name"] for b in mine["Buckets"]] == [bucket], "ListBuckets does not list the new bucket"
    owner = mine["Owner"]["ID"]
    assert re.fullmatch(r"[0-9a-f]{64}", owner), (
        f"ListBuckets reports an owner id of {len(owner)} characters; expected 64 lowercase hex"
    )
    acl = s3.get_bucket_acl(Bucket=bucket)
    assert acl["Owner"]["ID"] == owner, "the new bucket's ACL names an owner other than the caller"
    assert _grants(acl) == [("CanonicalUser", owner, "FULL_CONTROL")], (
        f"a new bucket's ACL holds {len(acl['Grants'])} grant(s) "
        f"{[(t, p, i == owner) for t, i, p in _grants(acl)]!r} as (type, permission, is-owner); "
        f"expected a single FULL_CONTROL grant to the owner"
    )

    pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert {f: pab.get(f) for f in _PAB_FLAGS} == {f: True for f in _PAB_FLAGS}, (
        f"a new bucket's Block Public Access settings are {pab!r}; expected all four enabled"
    )

    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert rules == [{"ObjectOwnership": "BucketOwnerEnforced"}], (
        f"a new bucket's ownership controls are {rules!r}; expected BucketOwnerEnforced"
    )

    got = _refusal(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert got == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
        f"GetBucketPolicy on a new bucket answered {got!r}; expected NoSuchBucketPolicy"
    )

    key = "private/report.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"owner eyes only")
    obj_acl = s3.get_object_acl(Bucket=bucket, Key=key)
    assert obj_acl["Owner"]["ID"] == owner, "the object is owned by someone other than the bucket owner"
    assert _grants(obj_acl) == [("CanonicalUser", owner, "FULL_CONTROL")], (
        f"an object uploaded with no ACL carries {len(obj_acl['Grants'])} grant(s); "
        f"expected a single FULL_CONTROL grant to the bucket owner"
    )

    public_key = "private/shared.txt"
    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key=public_key, Body=b"for everyone",
                                         ACL="public-read"))
    assert got == ("AccessControlListNotSupported", "The bucket does not allow ACLs"), (
        f"a public-read upload to a new bucket answered {got!r}; expected "
        f"AccessControlListNotSupported"
    )
    listed = sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in page.get("Contents", [])
    )
    assert listed == [key], f"the bucket lists {listed!r}; the refused upload must write nothing"

    after = s3.get_bucket_acl(Bucket=bucket)
    assert _grants(after) == [("CanonicalUser", owner, "FULL_CONTROL")], (
        f"the bucket ACL changed to {len(after['Grants'])} grant(s) after the object writes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
