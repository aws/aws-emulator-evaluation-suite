"""get-bucket-acl-after-bucket-delete-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-bucket-acl-after-bucket-delete-rejected"
GROUP = "bucket-acl"
SERVICES = ["s3"]

_GONE = ("NoSuchBucket", "The specified bucket does not exist")


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _acl_once_gone(s3, bucket: str, budget_s: float) -> tuple[str, str]:
    """Read the bucket's ACL until the delete is visible to it, then return the refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            s3.get_bucket_acl(Bucket=bucket)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"GetBucketAcl still answered for the deleted bucket after {budget_s:.0f}s")
        time.sleep(2)


def _remove_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A live bucket with ACLs enabled reads and writes an ACL naming its owner with FULL_CONTROL;
    once the bucket is deleted, reading or writing its ACL is refused NoSuchBucket rather than
    answering a stale or default ACL.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketAcl.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-aclgone-")

    # Object Ownership BucketOwnerPreferred keeps ACLs enabled, so PutBucketAcl is accepted.
    params = {"Bucket": bucket, "ObjectOwnership": "BucketOwnerPreferred"}
    # A bucket outside us-east-1 is created with its Region as the location constraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    owner_id = s3.list_buckets(Prefix=bucket, MaxBuckets=1)["Owner"]["ID"]
    assert re.fullmatch(r"[0-9a-f]{64}", owner_id), (
        f"the account's owner ID should be 64 lowercase hex characters, got {len(owner_id)} characters"
    )

    def _owner_full_control(label: str) -> None:
        acl = s3.get_bucket_acl(Bucket=bucket)
        same_owner = acl["Owner"]["ID"] == owner_id
        assert same_owner, (
            f"{label}: the ACL owner should equal the account's canonical user ID, "
            f"matches={same_owner}"
        )
        grants = [
            (g["Grantee"]["Type"], g["Grantee"].get("ID") == owner_id, g["Permission"])
            for g in acl["Grants"]
        ]
        assert grants == [("CanonicalUser", True, "FULL_CONTROL")], (
            f"{label}: the ACL should be one owner FULL_CONTROL grant, got {grants!r}"
        )

    _owner_full_control("a new bucket")
    # Writing the canned private ACL to the live bucket is accepted and leaves the owner grant.
    put = s3.put_bucket_acl(Bucket=bucket, ACL="private")
    status = put["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"PutBucketAcl on the live bucket answered HTTP {status}, expected 200"
    _owner_full_control("after PutBucketAcl private")

    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    got = _acl_once_gone(s3, bucket, 60.0)
    assert got == _GONE, f"GetBucketAcl on the deleted bucket answered {got!r}, expected {_GONE!r}"

    got = _refused(lambda: s3.put_bucket_acl(Bucket=bucket, ACL="private"))
    assert got == _GONE, f"PutBucketAcl on the deleted bucket answered {got!r}, expected {_GONE!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
