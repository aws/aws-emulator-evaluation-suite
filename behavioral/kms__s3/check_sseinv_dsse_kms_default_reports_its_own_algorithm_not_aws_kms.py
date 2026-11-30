"""sseinv-dsse-kms-default-reports-its-own-algorithm-not-aws-kms."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-dsse-kms-default-reports-its-own-algorithm-not-aws-kms"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:happy-path", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DSSE-KMS default round-trips as the literal `aws:kms:dsse`, never `aws:kms`, and its
    objects report the same algorithm and the same AWS-managed aws/s3 key an aws:kms default
    uses, so a "which buckets use KMS" partition does not collapse the two algorithms.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-dsse-"))

    _set_default(s3, bucket, "aws:kms:dsse")
    rule = _default_rule(s3, bucket)
    assert rule["ApplyServerSideEncryptionByDefault"] == {"SSEAlgorithm": "aws:kms:dsse"}, (
        f"the DSSE rule must round-trip with no key id added, got {rule!r}"
    )
    assert rule.get("BucketKeyEnabled") is False, (
        f"BucketKeyEnabled was omitted and must default to False, got {rule!r}"
    )
    put = s3.put_object(Bucket=bucket, Key="layered.txt", Body=b"two layers")
    assert put.get("ServerSideEncryption") == "aws:kms:dsse", f"PutObject reported {put!r}"
    head = s3.head_object(Bucket=bucket, Key="layered.txt")
    assert head.get("ServerSideEncryption") == "aws:kms:dsse", f"HeadObject reported {head!r}"
    aws_s3 = kms.describe_key(KeyId="alias/aws/s3")["KeyMetadata"]["Arn"]
    assert head.get("SSEKMSKeyId") == aws_s3, (
        f"a DSSE default without a key id uses alias/aws/s3 ({aws_s3!r}), got "
        f"{head.get('SSEKMSKeyId')!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="layered.txt")["Body"].read()
    assert body == b"two layers", f"layered.txt read back {body!r}"


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 literal: the one region whose CreateBucket must carry NO LocationConstraint
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _default_rule(s3, bucket: str) -> dict:
    """The bucket's single default-encryption rule, asserting there is exactly one."""
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"{bucket} reports {len(rules)} default-encryption rules: {rules!r}"
    return rules[0]


def _set_default(s3, bucket: str, algorithm: str, key_id: str | None = None,
                 bucket_key: bool | None = None) -> None:
    by_default = {"SSEAlgorithm": algorithm}
    if key_id is not None:
        by_default["KMSMasterKeyID"] = key_id
    rule = {"ApplyServerSideEncryptionByDefault": by_default}
    if bucket_key is not None:
        rule["BucketKeyEnabled"] = bucket_key
    s3.put_bucket_encryption(Bucket=bucket,
                             ServerSideEncryptionConfiguration={"Rules": [rule]})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
