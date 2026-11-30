"""put-object-acl-over-100-grants-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-acl-over-100-grants-rejected"
GROUP = "object-acl"
SERVICES = ["s3"]

#: The documented ceiling on grants in one ACL.
_MAX_GRANTS = 100
#: Permissions an object ACL grant may carry; cycled so the grants are not all alike.
_PERMISSIONS = ("READ", "READ_ACP", "WRITE_ACP", "FULL_CONTROL")
_REFUSAL = (
    "MalformedACLError",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"S3 accepted an ACL it should refuse and answered {answer!r}")


def _policy(owner_id: str, count: int) -> dict:
    """An AccessControlPolicy of ``count`` grants to the owner's canonical user."""
    grants = [
        {
            "Grantee": {"Type": "CanonicalUser", "ID": owner_id},
            "Permission": _PERMISSIONS[i % len(_PERMISSIONS)],
        }
        for i in range(count)
    ]
    return {"Owner": {"ID": owner_id}, "Grants": grants}


def _tally(grants: list) -> dict:
    """Grant count per permission."""
    counts: dict = {}
    for g in grants:
        counts[g["Permission"]] = counts.get(g["Permission"], 0) + 1
    return counts


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An object ACL holds at most 100 grants: exactly 100 are stored and read back, and a
    101-grant PutObjectAcl is refused and leaves the stored 100 in place.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-acl-cap-")
    params = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "grants/report.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"one hundred grants")
    owner_id = s3.get_object_acl(Bucket=bucket, Key=key)["Owner"]["ID"]

    # At the limit: all 100 grants are stored as sent.
    at_limit = _policy(owner_id, _MAX_GRANTS)
    s3.put_object_acl(Bucket=bucket, Key=key, AccessControlPolicy=at_limit)
    stored = s3.get_object_acl(Bucket=bucket, Key=key)["Grants"]
    assert len(stored) == _MAX_GRANTS, (
        f"an ACL of {_MAX_GRANTS} grants read back with {len(stored)} grants"
    )
    assert _tally(stored) == _tally(at_limit["Grants"]), (
        f"stored grants per permission {_tally(stored)!r} differ from the "
        f"{_tally(at_limit['Grants'])!r} sent"
    )

    # One past the limit is refused.
    got = _refusal(lambda: s3.put_object_acl(
        Bucket=bucket, Key=key, AccessControlPolicy=_policy(owner_id, _MAX_GRANTS + 1)))
    assert got == _REFUSAL, f"a {_MAX_GRANTS + 1}-grant ACL: expected {_REFUSAL!r}, got {got!r}"

    # The refused write left the stored ACL untouched.
    after = s3.get_object_acl(Bucket=bucket, Key=key)["Grants"]
    assert _tally(after) == _tally(stored), (
        f"after the refused write the ACL holds {_tally(after)!r}, expected {_tally(stored)!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == b"one hundred grants", f"the object's body changed to {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
