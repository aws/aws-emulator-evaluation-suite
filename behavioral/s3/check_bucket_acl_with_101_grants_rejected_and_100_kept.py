"""bucket-acl-with-101-grants-rejected-and-100-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-acl-with-101-grants-rejected-and-100-kept"
GROUP = "acl"
SERVICES = ["s3"]

_PERMISSIONS = ("READ", "WRITE", "READ_ACP", "WRITE_ACP", "FULL_CONTROL")


def _undo(fn, *gone: str):
    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (err.get("Code"), err.get("Message"))
    raise AssertionError(f"the call was accepted: {out.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}")


def _grants(owner_id: str, count: int) -> list:
    """``count`` grants to the bucket owner, cycling through the ACL permissions."""
    return [
        {"Grantee": {"Type": "CanonicalUser", "ID": owner_id}, "Permission": _PERMISSIONS[i % 5]}
        for i in range(count)
    ]


def _pairs(grants: list) -> list:
    """The grants as a sorted multiset of (grantee type, grantee id, permission)."""
    return sorted((g["Grantee"]["Type"], g["Grantee"]["ID"], g["Permission"]) for g in grants)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket ACL holds at most 100 grants: 100 are stored, 101 are refused and the stored
    ACL is left exactly as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-aclmax-")
    params = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    owner = s3.get_bucket_acl(Bucket=bucket)["Owner"]
    at_limit = _grants(owner["ID"], 100)
    s3.put_bucket_acl(Bucket=bucket, AccessControlPolicy={"Owner": owner, "Grants": at_limit})
    sent = _pairs(at_limit)
    stored = _pairs(s3.get_bucket_acl(Bucket=bucket)["Grants"])
    assert stored == sent, (
        f"an ACL of 100 grants read back as {len(stored)} grants that differ from the ones sent"
    )

    over = _grants(owner["ID"], 101)
    got = _refusal(
        lambda: s3.put_bucket_acl(Bucket=bucket, AccessControlPolicy={"Owner": owner, "Grants": over})
    )
    expected = ("MalformedACLError", "The XML you provided was not well-formed or did not validate against our published schema")
    assert got == expected, f"an ACL of 101 grants was answered {got!r}, expected {expected!r}"

    after = _pairs(s3.get_bucket_acl(Bucket=bucket)["Grants"])
    assert after == sent, (
        f"the refused ACL changed the stored one: {len(after)} grants now, {len(sent)} sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
