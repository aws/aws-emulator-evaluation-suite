"""put-object-acl-unknown-permission-value-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-acl-unknown-permission-value-rejected"
GROUP = "object-acl"
SERVICES = ["s3"]

_KEY = "reports/q3.csv"
_MALFORMED = (
    "MalformedACLError",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _gone_ok(fn, *codes: str) -> None:
    """One delete call; it returns quietly only when S3 says the thing is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _remove_bucket(s3, bucket: str) -> None:
    """Delete each object in ``bucket`` and then the bucket."""
    try:
        pages = list(s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        for obj in page.get("Contents") or []:
            _gone_ok(lambda k=obj["Key"]: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey")
    _gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises instead, quoting the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the ACL to be refused, but PutObjectAcl succeeded: {result!r}")


def _permissions(acl: dict) -> list:
    """Sorted permissions the object owner holds in ``acl``; any other grantee is quoted by type."""
    owner_id = acl["Owner"]["ID"]
    return sorted(
        g["Permission"] if g["Grantee"].get("ID") == owner_id else f"{g['Grantee'].get('Type')}:{g['Permission']}"
        for g in acl["Grants"]
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object ACL whose grant names a permission outside the five S3 defines is refused as
    malformed and the object keeps its ACL; the same grant naming READ is applied.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Grant.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-aclperm-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"region,total\nwest,7\n")
    before = s3.get_object_acl(Bucket=bucket, Key=_KEY)
    assert _permissions(before) == ["FULL_CONTROL"], (
        f"a new object should carry only the owner's FULL_CONTROL; got {_permissions(before)!r}"
    )
    me = {"Type": "CanonicalUser", "ID": before["Owner"]["ID"]}

    def policy(permission: str) -> dict:
        return {"Owner": {"ID": me["ID"]}, "Grants": [{"Grantee": me, "Permission": permission}]}

    got = _refusal(lambda: s3.put_object_acl(
        Bucket=bucket, Key=_KEY, AccessControlPolicy=policy("READ_WRITE")))
    assert got == _MALFORMED, f"a grant of permission READ_WRITE should be refused as {_MALFORMED!r}; got {got!r}"

    kept = _permissions(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert kept == ["FULL_CONTROL"], f"the refused ACL still changed the object's grants to {kept!r}"

    s3.put_object_acl(Bucket=bucket, Key=_KEY, AccessControlPolicy=policy("READ"))
    applied = _permissions(s3.get_object_acl(Bucket=bucket, Key=_KEY))
    assert applied == ["READ"], f"the same ACL naming READ should leave only READ; got {applied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
