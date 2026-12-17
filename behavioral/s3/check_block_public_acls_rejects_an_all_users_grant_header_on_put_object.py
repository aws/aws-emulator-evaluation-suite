"""block-public-acls-rejects-an-all-users-grant-header-on-put-object."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "block-public-acls-rejects-an-all-users-grant-header-on-put-object"
GROUP = "public-access-block"
SERVICES = ["s3"]

_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an acceptance is a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BlockPublicAcls makes PutObject with an AllUsers x-amz-grant-read AccessDenied and stores
    nothing; an owner READ grant is stored, and with only IgnorePublicAcls on the AllUsers upload is
    stored while GetObjectAcl reports none of its ignored public grant.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bpa-")
    create = {"Bucket": bucket, "ObjectOwnership": "ObjectWriter"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    config = {"BlockPublicAcls": True, "IgnorePublicAcls": False,
              "BlockPublicPolicy": True, "RestrictPublicBuckets": False}
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=config)
    read = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert read == config, f"GetPublicAccessBlock read {read!r}, expected exactly {config!r}"

    owner = s3.get_bucket_acl(Bucket=bucket)["Owner"]["ID"]
    assert re.fullmatch(r"[0-9a-f]{64}", owner), "the bucket owner's canonical id is not 64 hex characters"
    s3.put_object(Bucket=bucket, Key="owner-read.txt", Body=b"granted to the owner",
                  GrantRead=f'id="{owner}"')
    grants = {(g["Grantee"].get("ID") or g["Grantee"].get("URI"), g["Permission"])
              for g in s3.get_object_acl(Bucket=bucket, Key="owner-read.txt")["Grants"]}
    assert (owner, "READ") in grants, f"the owner READ grant header was not stored; grants are {grants!r}"

    # The refusal names the calling principal, so it is read at run time rather than written down.
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    denied = ("AccessDenied",
              f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
              f'"arn:{partition}:s3:::{bucket}/all-users.txt" because public ACLs are prevented by the '
              "BlockPublicAcls setting in S3 Block Public Access.")
    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key="all-users.txt", Body=b"granted to everyone",
                                         GrantRead=f'uri="{_ALL_USERS}"'))
    assert got == denied, (
        f"PutObject granting AllUsers READ under BlockPublicAcls gave code {got[0]!r}; "
        f"message matches the BlockPublicAcls refusal: {got[1] == denied[1]!r}")

    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key="all-users.txt"))
    assert missing[0] == "404", f"HeadObject on the refused key gave {missing!r}, expected a 404"
    keys = sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for o in page.get("Contents", []))
    assert keys == ["owner-read.txt"], f"the bucket lists {keys!r}; only the owner-granted object may exist"

    # Lifting only the block keeps the stored public grant ignored, so the object stays private.
    lifted = {**config, "BlockPublicAcls": False, "IgnorePublicAcls": True}
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=lifted)
    read = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert read == lifted, f"GetPublicAccessBlock read {read!r}, expected exactly {lifted!r}"
    s3.put_object(Bucket=bucket, Key="all-users.txt", Body=b"granted to everyone",
                  GrantRead=f'uri="{_ALL_USERS}"')
    stored = {(g["Grantee"].get("ID") or g["Grantee"].get("URI"), g["Permission"])
              for g in s3.get_object_acl(Bucket=bucket, Key="all-users.txt")["Grants"]}
    assert stored == set(), (
        f"under IgnorePublicAcls the AllUsers-only object reads grants {stored!r}, expected none reported")
    body = s3.get_object(Bucket=bucket, Key="all-users.txt")["Body"].read()
    assert body == b"granted to everyone", "the AllUsers upload did not read back"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
