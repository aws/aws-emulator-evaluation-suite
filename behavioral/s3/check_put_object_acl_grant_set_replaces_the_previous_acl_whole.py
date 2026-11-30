"""put-object-acl-grant-set-replaces-the-previous-acl-whole."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-acl-grant-set-replaces-the-previous-acl-whole"
GROUP = "object-acl"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"
_BODY = b"acl replacement leaves these bytes alone\n"


def _ignore_missing(fn, *codes: str) -> None:
    """Run one delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version in ``bucket``, then the bucket itself."""
    try:
        pages = list(s3.get_paginator("list_object_versions").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            _ignore_missing(
                lambda k=v["Key"], vid=v["VersionId"]: s3.delete_object(
                    Bucket=bucket, Key=k, VersionId=vid),
                "NoSuchKey", "NoSuchVersion")
    _ignore_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")


def _pairs(acl: dict) -> list:
    """The ACL's grants as sorted (grantee, permission) pairs, the object owner read as "owner"."""
    owner_id = acl["Owner"]["ID"]
    out = []
    for grant in acl["Grants"]:
        grantee = grant["Grantee"]
        if grantee.get("Type") == "CanonicalUser" and grantee.get("ID") == owner_id:
            who = "owner"
        else:
            who = grantee.get("URI") or "another-canonical-user"
        out.append((who, grant["Permission"]))
    return sorted(out)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each PutObjectAcl, by body or by grant header, replaces the object's whole ACL: no grant
    survives from the previous ACL, and the object's bytes and ETag stay as written.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectAcl.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-aclswap-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    etag = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)["ETag"]
    initial = s3.get_object_acl(Bucket=bucket, Key=_KEY)
    assert _pairs(initial) == [("owner", "FULL_CONTROL")], (
        f"a new object's default ACL should be the owner's FULL_CONTROL alone; got {_pairs(initial)!r}"
    )
    owner = {"ID": initial["Owner"]["ID"]}
    me = {"Type": "CanonicalUser", "ID": owner["ID"]}

    s3.put_object_acl(Bucket=bucket, Key=_KEY, AccessControlPolicy={
        "Owner": owner,
        "Grants": [{"Grantee": me, "Permission": "READ"}, {"Grantee": me, "Permission": "READ_ACP"}],
    })
    after_body = _pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert after_body == [("owner", "READ"), ("owner", "READ_ACP")], (
        f"a body ACL of READ and READ_ACP should replace FULL_CONTROL entirely; got {after_body!r}"
    )

    s3.put_object_acl(Bucket=bucket, Key=_KEY, GrantWriteACP=f"id={owner['ID']}")
    after_header = _pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert after_header == [("owner", "WRITE_ACP")], (
        f"a lone x-amz-grant-write-acp header should leave only WRITE_ACP; got {after_header!r}"
    )

    s3.put_object_acl(Bucket=bucket, Key=_KEY, ACL="private")
    after_canned = _pairs(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert after_canned == [("owner", "FULL_CONTROL")], (
        f"the private canned ACL should restore the owner's FULL_CONTROL alone; got {after_canned!r}"
    )

    got = s3.get_object(Bucket=bucket, Key=_KEY)
    data = got["Body"].read()
    assert data == _BODY, f"three ACL replacements changed the object's bytes to {data!r}"
    assert got["ETag"] == etag, (
        f"the object's ETag moved from {etag!r} to {got['ETag']!r} across ACL replacements"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
