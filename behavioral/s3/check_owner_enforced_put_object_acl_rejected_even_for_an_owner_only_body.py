"""owner-enforced-put-object-acl-rejected-even-for-an-owner-only-body."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "owner-enforced-put-object-acl-rejected-even-for-an-owner-only-body"
GROUP = "object-ownership"
SERVICES = ["s3"]

_LOG_DELIVERY = "http://acs.amazonaws.com/groups/s3/LogDelivery"
_NO_ACLS = ("AccessControlListNotSupported", "The bucket does not allow ACLs")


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


def _set_ownership(s3, bucket: str, value: str) -> None:
    s3.put_bucket_ownership_controls(Bucket=bucket, OwnershipControls={"Rules": [{"ObjectOwnership": value}]})
    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert rules == [{"ObjectOwnership": value}], (
        f"GetBucketOwnershipControls after putting {value} read {rules!r}")


def _grants(s3, bucket: str, key: str) -> set:
    acl = s3.get_object_acl(Bucket=bucket, Key=key)
    return {(g["Grantee"].get("ID") or g["Grantee"].get("URI"), g["Permission"]) for g in acl["Grants"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """Under BucketOwnerEnforced an upload with ACL bucket-owner-full-control is stored, but PutObjectAcl
    is AccessControlListNotSupported even for a body granting only the owner FULL_CONTROL, and leaves
    the stored grants; once ObjectWriter is back the identical body is applied.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ocx-")
    create = {"Bucket": bucket, "ObjectOwnership": "ObjectWriter"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "ledger.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"ownership controls under test")
    owner = s3.get_object_acl(Bucket=bucket, Key=key)["Owner"]["ID"]
    assert re.fullmatch(r"[0-9a-f]{64}", owner), "the object owner's canonical id is not 64 hex characters"
    owner_full = {"Grantee": {"Type": "CanonicalUser", "ID": owner}, "Permission": "FULL_CONTROL"}
    s3.put_object_acl(Bucket=bucket, Key=key, AccessControlPolicy={"Owner": {"ID": owner}, "Grants": [
        owner_full, {"Grantee": {"Type": "Group", "URI": _LOG_DELIVERY}, "Permission": "READ"}]})
    with_log = {(owner, "FULL_CONTROL"), (_LOG_DELIVERY, "READ")}
    assert _grants(s3, bucket, key) == with_log, "the ObjectWriter bucket did not store the LogDelivery READ grant"

    _set_ownership(s3, bucket, "BucketOwnerEnforced")
    s3.put_object(Bucket=bucket, Key="canned.txt", Body=b"canned owner ACL", ACL="bucket-owner-full-control")
    canned = _grants(s3, bucket, "canned.txt")
    assert canned == {(owner, "FULL_CONTROL")}, f"the canned bucket-owner-full-control upload reads grants {canned!r}"

    owner_only = {"Owner": {"ID": owner}, "Grants": [owner_full]}
    got = _refusal(lambda: s3.put_object_acl(Bucket=bucket, Key=key, AccessControlPolicy=owner_only))
    assert got == _NO_ACLS, f"an owner-only PutObjectAcl under BucketOwnerEnforced gave {got!r}, expected {_NO_ACLS!r}"
    enforced_view = _grants(s3, bucket, key)
    assert enforced_view == {(owner, "FULL_CONTROL")}, (
        f"under BucketOwnerEnforced the object ACL reads {enforced_view!r}; only the owner may show")

    _set_ownership(s3, bucket, "ObjectWriter")
    kept = _grants(s3, bucket, key)
    assert kept == with_log, f"after the refused call and re-enabling ACLs the grants read {kept!r}, expected {with_log!r}"

    s3.put_object_acl(Bucket=bucket, Key=key, AccessControlPolicy=owner_only)
    applied = _grants(s3, bucket, key)
    assert applied == {(owner, "FULL_CONTROL")}, f"the identical owner-only body applied grants {applied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
