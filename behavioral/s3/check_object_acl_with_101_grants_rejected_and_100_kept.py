"""object-acl-with-101-grants-rejected-and-100-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-acl-with-101-grants-rejected-and-100-kept"
GROUP = "acl"
SERVICES = ["s3"]

_KEY = "ledger/2024.csv"
_BODY = b"id,amount\n1,10\n"


def _guarded(fn, *gone: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _remove_bucket(s3, bucket: str) -> None:
    _guarded(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchKey", "NoSuchBucket")()
    _guarded(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _owner_grants(owner_id: str, n: int) -> list:
    """``n`` grants naming the object owner, the permission rotating so neighbours differ."""
    perms = ["READ", "READ_ACP", "WRITE_ACP", "FULL_CONTROL"]
    return [
        {"Grantee": {"ID": owner_id, "Type": "CanonicalUser"}, "Permission": perms[n_i % len(perms)]}
        for n_i in range(n)
    ]


def _normalised(grants: list) -> list:
    """Grants reduced to a sorted multiset of (grantee type, grantee id, permission)."""
    return sorted((g["Grantee"]["Type"], g["Grantee"]["ID"], g["Permission"]) for g in grants)


def _refused_with(fn):
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError("PutObjectAcl accepted the ACL")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object ACL holds at most 100 grants: PutObjectAcl stores 100 and refuses 101, leaving
    the object's ACL and its bytes as they were.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-oacl-")
    create = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)
    owner = s3.get_object_acl(Bucket=bucket, Key=_KEY)["Owner"]

    hundred = _owner_grants(owner["ID"], 100)
    s3.put_object_acl(Bucket=bucket, Key=_KEY, AccessControlPolicy={"Owner": owner, "Grants": hundred})
    written = _normalised(hundred)
    kept = _normalised(s3.get_object_acl(Bucket=bucket, Key=_KEY)["Grants"])
    assert kept == written, f"GetObjectAcl read {len(kept)} grants that differ from the 100 written"

    code_msg = _refused_with(
        lambda: s3.put_object_acl(
            Bucket=bucket,
            Key=_KEY,
            AccessControlPolicy={"Owner": owner, "Grants": _owner_grants(owner["ID"], 101)},
        )
    )
    assert code_msg == (
        "MalformedACLError",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"101 object grants were refused as {code_msg!r}"

    now = _normalised(s3.get_object_acl(Bucket=bucket, Key=_KEY)["Grants"])
    assert now == written, (
        f"the refused ACL altered the object's grants: {len(now)} now, {len(written)} written"
    )
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert body == _BODY, f"the object's bytes changed to {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
