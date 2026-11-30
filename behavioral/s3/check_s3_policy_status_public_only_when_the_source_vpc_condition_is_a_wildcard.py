"""s3-policy-status-public-only-when-the-source-vpc-condition-is-a-wildcard."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "s3-policy-status-public-only-when-the-source-vpc-condition-is-a-wildcard"
GROUP = "public-access-block-exposure"
SERVICES = ["s3"]


_ALL_BLOCKED = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True}


@tags("axis:happy-path", "cap:c7", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A Principal "*" grant conditioned on a fixed aws:SourceVpc is non-public (accepted under
    BlockPublicPolicy, IsPublic false), while the same grant with a wildcard SourceVpc is public:
    refused under the block, then accepted once it is lifted and read as IsPublic true.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, "sim2real-polvpc-")
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=_ALL_BLOCKED)

    fixed = _vpc_read_policy(bucket, "StringEquals", "vpc-1a2b3c4d")
    _poll_until(lambda: _outcome(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(fixed))),
                lambda o: o == "OK", timeout_s=60.0,
                description="a fixed-SourceVpc grant is accepted under BlockPublicPolicy")
    status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    assert status == {"IsPublic": False}, (
        f"a grant scoped to one fixed VPC id must read IsPublic False; got {status!r}"
    )

    wildcard = _vpc_read_policy(bucket, "StringLike", "vpc-*")
    caller = _caller_arn(ctx)
    got = _rejection(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(wildcard)))
    assert got == ("AccessDenied", (
        f"User: {caller} is not authorized to perform: s3:PutBucketPolicy on resource: "
        f"\"arn:aws:s3:::{bucket}\" because public policies are prevented by the "
        f"BlockPublicPolicy setting in S3 Block Public Access."
    )), f"a wildcard SourceVpc grant is public and must be refused by BlockPublicPolicy; got {got!r}"
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored == fixed, f"the refused put must leave the fixed-VPC policy in place; got {stored!r}"

    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        **_ALL_BLOCKED, "BlockPublicPolicy": False})
    _poll_until(lambda: _outcome(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(wildcard))),
                lambda o: o == "OK", timeout_s=120.0,
                description="the wildcard grant is accepted once BlockPublicPolicy is lifted")
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored == wildcard, f"the wildcard policy must read back as written; got {stored!r}"
    status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    assert status == {"IsPublic": True}, (
        f"a grant whose SourceVpc condition is a wildcard must read IsPublic True; got {status!r}"
    )


def _vpc_read_policy(bucket: str, operator: str, vpc: str) -> dict:
    """A Principal "*" GetObject grant whose only condition is aws:SourceVpc under `operator`."""
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "VpcRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {operator: {"aws:SourceVpc": vpc}}}]}


def _new_bucket(ctx, prefix: str, region: str | None = None, **create_kw) -> str:
    """A uniquely-named, tagged bucket whose version-aware teardown is registered at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if region != "us-east-1" and "CreateBucketConfiguration" not in params:
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raises unless already gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code it raised: the probe for a bounded poll."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _poll_until(probe, predicate, *, timeout_s: float = 120.0, interval_s: float = 2.0,
                description: str = "condition"):
    """Return the first probe() result satisfying predicate; raise naming the last one on timeout."""
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last result: {last!r}")


def _caller_arn(ctx) -> str:
    """The calling identity's ARN, read live from STS (never a literal)."""
    return ctx.client("sts").get_caller_identity()["Arn"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
