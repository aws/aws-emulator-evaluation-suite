"""object-writer-copy-with-exec-read-canned-acl-adds-one-read-grant."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-writer-copy-with-exec-read-canned-acl-adds-one-read-grant"
GROUP = "acl"
SERVICES = ["s3"]

_CANONICAL_ID = re.compile(r"^[0-9a-f]{64}$")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; a failure other than absence raises."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _grants(s3, bucket: str, key: str):
    """(owner id, sorted (type, id-or-uri, permission) triples) of the object's ACL."""
    acl = s3.get_object_acl(Bucket=bucket, Key=key)
    rows = []
    for grant in acl["Grants"]:
        grantee = grant["Grantee"]
        rows.append((grantee["Type"], grantee.get("ID") or grantee.get("URI"), grant["Permission"]))
    return acl["Owner"]["ID"], sorted(rows)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """On an ObjectWriter bucket with Block Public Access on, a copy written with aws-exec-read
    carries the owner's FULL_CONTROL plus one READ grant, exactly as a PutObject with that canned
    ACL does, while a copy without x-amz-acl carries only the owner's grant.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#canned-acl
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-acl-ow-")
    params = {"Bucket": bucket, "ObjectOwnership": "ObjectWriter"}
    # us-east-1 is CreateBucket's implicit Region and takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ownership = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert ownership == [{"ObjectOwnership": "ObjectWriter"}], (
        f"the bucket's ownership rules are {ownership!r}, expected ObjectWriter only"
    )
    block = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert block == {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                     "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, (
        f"a new bucket's Block Public Access is {block!r}, expected every setting on"
    )

    body = b"exec-read source bytes"
    s3.put_object(Bucket=bucket, Key="source.bin", Body=body)

    put = s3.put_object(Bucket=bucket, Key="put-exec-read.bin", Body=body, ACL="aws-exec-read")
    assert put["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"PutObject with aws-exec-read answered {put['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    copied = s3.copy_object(Bucket=bucket, Key="copy-exec-read.bin", ACL="aws-exec-read",
                            CopySource={"Bucket": bucket, "Key": "source.bin"})
    assert copied["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"CopyObject with aws-exec-read answered {copied['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    plain = s3.copy_object(Bucket=bucket, Key="copy-plain.bin",
                           CopySource={"Bucket": bucket, "Key": "source.bin"})
    assert plain["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"CopyObject without an ACL answered {plain['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    owner, put_grants = _grants(s3, bucket, "put-exec-read.bin")
    assert _CANONICAL_ID.match(owner), f"the object owner id has shape {len(owner)} chars, not 64 hex"
    owner_grant = ("CanonicalUser", owner, "FULL_CONTROL")
    assert len(put_grants) == 2 and owner_grant in put_grants, (
        f"PutObject with aws-exec-read must carry the owner FULL_CONTROL and one more grant; got "
        f"{[(t, p, i == owner) for t, i, p in put_grants]!r} as (type, permission, is-owner)"
    )
    extra = [g for g in put_grants if g != owner_grant][0]
    assert extra[0] == "CanonicalUser" and extra[2] == "READ", (
        f"the grant aws-exec-read adds is {extra[0]!r}/{extra[2]!r}, expected CanonicalUser/READ"
    )
    # The READ grantee is an AWS-owned identity whose canonical id the documentation does not
    # publish, so it is graded by shape and by equality between the PutObject and the copy.
    grantee = extra[1] or ""
    assert grantee != owner and _CANONICAL_ID.match(grantee), (
        f"the READ grantee must be a 64-hex canonical user other than the owner; got an id of "
        f"{len(grantee)} chars, 64-hex={bool(_CANONICAL_ID.match(grantee))}, "
        f"same as owner={grantee == owner}"
    )

    copy_owner, copy_grants = _grants(s3, bucket, "copy-exec-read.bin")
    assert copy_owner == owner, (
        f"the copy's owner must equal the PutObject control's owner; copy owner id has "
        f"{len(copy_owner)} chars, 64-hex={bool(_CANONICAL_ID.match(copy_owner))}, same=False"
    )
    assert copy_grants == put_grants, (
        "the copy written with aws-exec-read carries a grant list different from the PutObject "
        f"control: {[(t, p, i == owner) for t, i, p in copy_grants]!r} as (type, permission, is-owner)"
    )

    plain_owner, plain_grants = _grants(s3, bucket, "copy-plain.bin")
    assert plain_owner == owner and plain_grants == [owner_grant], (
        "a copy written without x-amz-acl must carry only the owner FULL_CONTROL grant; got "
        f"{[(t, p, i == owner) for t, i, p in plain_grants]!r} as (type, permission, is-owner)"
    )

    got = s3.get_object(Bucket=bucket, Key="copy-exec-read.bin")["Body"].read()
    assert got == body, f"the copy serves {got!r}, expected the source bytes {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
