
"""s3-pab-policy-status-without-a-policy-rejected-no-such-bucket-policy."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-policy-status-without-a-policy-rejected-no-such-bucket-policy"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetBucketPolicyStatus distinguishes no policy, a private policy, and policy removal.

    A policy-less bucket raises NoSuchBucketPolicy; an account-scoped policy answers
    IsPublic False; deleting that policy returns the bucket to NoSuchBucketPolicy.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-nopol-")
    no_policy = ("NoSuchBucketPolicy", "The bucket policy does not exist")

    got = _error(lambda: s3.get_bucket_policy_status(Bucket=bucket))
    assert got == no_policy, (
        f"GetBucketPolicyStatus on a bucket with no policy must raise {no_policy!r}; got {got!r}"
    )

    s3.put_bucket_policy(Bucket=bucket, Policy=_account_read_policy(bucket, _account_id(ctx)))
    status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    assert status == {"IsPublic": False}, (
        f"with an account-scoped policy in place the status must be IsPublic False; got {status!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    got_after_delete = _error(lambda: s3.get_bucket_policy_status(Bucket=bucket))
    assert got_after_delete == no_policy, (
        f"deleting the policy must return the bucket to {no_policy!r}; got {got_after_delete!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a missing bucket is already gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise



def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")



def _public_read_policy(bucket: str) -> str:
    """A bucket policy granting s3:GetObject to every principal — public by S3's definition."""
    import json

    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*"}]})


def _account_read_policy(bucket: str, account: str) -> str:
    """A bucket policy granting s3:GetObject to the owning account only — not public."""
    import json

    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "AccountRead", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*"}]})



def _account_id(ctx) -> str:
    """The caller's account id, read live from STS (never a literal)."""
    return ctx.client("sts").get_caller_identity()["Account"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
