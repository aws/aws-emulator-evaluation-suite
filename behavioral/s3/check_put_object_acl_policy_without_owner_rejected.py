"""put-object-acl-policy-without-owner-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-acl-policy-without-owner-rejected"
GROUP = "object-acl"
SERVICES = ["s3"]

_KEY = "inbox/note.json"
_PAYLOAD = b'{"status": "draft"}'
_MALFORMED = (
    "MalformedACLError",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _swallow_absent(fn, *codes: str) -> None:
    """A single delete that tolerates only the given not-found codes."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _bucket_teardown(s3, bucket: str) -> None:
    """Remove the bucket's objects, then the bucket."""
    try:
        pages = list(s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        for item in page.get("Contents") or []:
            _swallow_absent(lambda k=item["Key"]: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey")
    _swallow_absent(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")


def _err(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; it raises if the call goes through."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"PutObjectAcl without an Owner was accepted: {out!r}")


def _grants(acl: dict) -> list:
    """Sorted (is-owner, permission) pairs of ``acl``."""
    owner_id = acl["Owner"]["ID"]
    return sorted((g["Grantee"].get("ID") == owner_id, g["Permission"]) for g in acl["Grants"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An AccessControlPolicy body with grants but no Owner element is refused as malformed and
    leaves the object's ACL and bytes as they were; the same body with its Owner is applied.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectAcl.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_AccessControlPolicy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-aclowner-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _bucket_teardown(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=_PAYLOAD)
    start = s3.get_object_acl(Bucket=bucket, Key=_KEY)
    assert _grants(start) == [(True, "FULL_CONTROL")], (
        f"a new object should hold the owner's FULL_CONTROL only; got {_grants(start)!r}"
    )
    owner_id = start["Owner"]["ID"]
    grants = [{"Grantee": {"Type": "CanonicalUser", "ID": owner_id}, "Permission": "READ_ACP"}]

    got = _err(lambda: s3.put_object_acl(
        Bucket=bucket, Key=_KEY, AccessControlPolicy={"Grants": grants}))
    assert got == _MALFORMED, f"an ACL body with no Owner should be refused as {_MALFORMED!r}; got {got!r}"

    unchanged = _grants(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert unchanged == [(True, "FULL_CONTROL")], (
        f"the refused ACL body still altered the object's grants: {unchanged!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert body == _PAYLOAD, f"the refused ACL body changed the object's bytes to {body!r}"

    s3.put_object_acl(Bucket=bucket, Key=_KEY,
                      AccessControlPolicy={"Owner": {"ID": owner_id}, "Grants": grants})
    applied = _grants(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert applied == [(True, "READ_ACP")], f"the body with its Owner should leave only READ_ACP; got {applied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
