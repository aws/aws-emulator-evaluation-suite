
"""s3-pab-block-public-policy-rejects-a-public-policy-under-the-upstream-shape."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-block-public-policy-rejects-a-public-policy-under-the-upstream-shape"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under the three-member block (BlockPublicAcls omitted, read back as explicit False),
    PutBucketPolicy still refuses a Principal "*" policy as AccessDenied and stores nothing; an
    account-scoped policy of the same shape is accepted and read back whole.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-bpp-")
    _put_pab(s3, bucket, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)

    read_back = _pab(s3, bucket)
    assert read_back == {
        "BlockPublicAcls": False, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    }, (
        f"the omitted member must read back as an explicit False, not stay absent; got {read_back!r}"
    )

    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    code, message = _error(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=_public_read_policy(bucket)))
    assert (code, message) == ("AccessDenied", (
        f"User: {caller_arn} is not authorized to perform: s3:PutBucketPolicy on resource: "
        f"\"arn:aws:s3:::{bucket}\" because public policies are prevented by the "
        f"BlockPublicPolicy setting in S3 Block Public Access."
    )), f"a public policy under BlockPublicPolicy must be AccessDenied; got {(code, message)!r}"

    absent_code, absent_message = _error(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert (absent_code, absent_message) == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
        f"the refused policy must not have been stored; GetBucketPolicy gave "
        f"{(absent_code, absent_message)!r}"
    )

    import json

    account = _account_id(ctx)
    s3.put_bucket_policy(Bucket=bucket, Policy=_account_read_policy(bucket, account))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored == {
        "Version": "2012-10-17", "Statement": [{
            "Sid": "AccountRead", "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
        }],
    }, f"the account-scoped control policy must be accepted and read back whole; got {stored!r}"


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
    """Delete every object VERSION and delete marker, then the bucket."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _put_pab(s3, bucket: str, **flags) -> None:
    """Write a PublicAccessBlockConfiguration carrying exactly the members passed."""
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(flags))


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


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
