"""ownership-controls-lowercase-value-rejected-and-object-writer-acls-still-accepted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ownership-controls-lowercase-value-rejected-and-object-writer-acls-still-accepted'
GROUP = 'ownership'
SERVICES = ['s3']


def _remove_bucket(s3, bucket: str) -> None:
    """Delete each object version and delete marker, then the bucket; an absent bucket is fine."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                     for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _err(fn) -> tuple[str, str]:
    """(Code, Message) of the refusal; an accepted call raises naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ownership(s3, bucket: str) -> list:
    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    return [r["ObjectOwnership"] for r in rules]


def _await_ownership(s3, bucket: str, want: str, budget_s: float = 60.0) -> list:
    """Poll the ownership rule until it reads `want`; raise with the last read at the deadline."""
    deadline = time.monotonic() + budget_s
    seen = _ownership(s3, bucket)
    while seen != [want] and time.monotonic() < deadline:
        time.sleep(2.0)
        seen = _ownership(s3, bucket)
    assert seen == [want], f"ownership rules read {seen!r}, expected [{want!r}]"
    return seen


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ObjectOwnership 'bucketownerenforced' in lowercase is refused and ObjectWriter keeps
    accepting a READ grant on PutObject; the exact 'BucketOwnerEnforced' then refuses that upload.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ocase-")
    s3.create_bucket(Bucket=bucket, ObjectOwnership="ObjectWriter",
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    _await_ownership(s3, bucket, "ObjectWriter")
    # A grant of READ alone is an ACL that is not equivalent to bucket-owner-full-control.
    read_only = f"id={s3.get_bucket_acl(Bucket=bucket)['Owner']['ID']}"

    s3.put_object(Bucket=bucket, Key="a.txt", Body=b"alpha", GrantRead=read_only)

    got = _err(lambda: s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": [{"ObjectOwnership": "bucketownerenforced"}]}))
    assert got == ("MalformedXML",
                   "The XML you provided was not well-formed or did not validate against our "
                   "published schema"), (
        f"ObjectOwnership 'bucketownerenforced' answered {got!r}"
    )
    assert _ownership(s3, bucket) == ["ObjectWriter"], (
        f"the refused put changed the ownership rules to {_ownership(s3, bucket)!r}"
    )
    s3.put_object(Bucket=bucket, Key="b.txt", Body=b"bravo", GrantRead=read_only)
    grants = s3.get_object_acl(Bucket=bucket, Key="b.txt")["Grants"]
    assert [g["Permission"] for g in grants] == ["READ"], (
        f"an ACL'd upload under ObjectWriter carries grants {grants!r}"
    )

    s3.put_bucket_ownership_controls(
        Bucket=bucket, OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]})
    _await_ownership(s3, bucket, "BucketOwnerEnforced")
    blocked = _err(lambda: s3.put_object(Bucket=bucket, Key="c.txt", Body=b"charlie",
                                         GrantRead=read_only))
    assert blocked == ("AccessControlListNotSupported", "The bucket does not allow ACLs"), (
        f"an ACL'd upload under BucketOwnerEnforced answered {blocked!r}"
    )
    missing = _err(lambda: s3.head_object(Bucket=bucket, Key="c.txt"))
    assert missing[0] == "404", f"the refused upload left an object: {missing!r}"
    s3.put_object(Bucket=bucket, Key="c.txt", Body=b"charlie")
    body = s3.get_object(Bucket=bucket, Key="c.txt")["Body"].read()
    assert body == b"charlie", f"the upload without an ACL reads back {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
