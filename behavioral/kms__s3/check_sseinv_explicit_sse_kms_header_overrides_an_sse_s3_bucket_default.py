"""sseinv-explicit-sse-kms-header-overrides-an-sse-s3-bucket-default."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-explicit-sse-kms-header-overrides-an-sse-s3-bucket-default"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A per-request aws:kms header on an SSE-S3-default bucket yields an SSE-KMS object under
    alias/aws/s3, while a header-less write next to it stays AES256 and the bucket's own rule
    never changes: the bucket-level report and the object-level truth can diverge.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-hdr-"))

    s3.put_object(Bucket=bucket, Key="plain.txt", Body=b"plain")
    s3.put_object(Bucket=bucket, Key="headed.txt", Body=b"headed", ServerSideEncryption="aws:kms")

    rule = _default_rule(s3, bucket)["ApplyServerSideEncryptionByDefault"]
    assert rule == {"SSEAlgorithm": "AES256"}, f"the bucket rule must still be SSE-S3: {rule!r}"
    plain = s3.head_object(Bucket=bucket, Key="plain.txt")
    headed = s3.head_object(Bucket=bucket, Key="headed.txt")
    assert plain.get("ServerSideEncryption") == "AES256", f"plain.txt: {plain!r}"
    assert headed.get("ServerSideEncryption") == "aws:kms", f"headed.txt: {headed!r}"
    aws_s3 = kms.describe_key(KeyId="alias/aws/s3")["KeyMetadata"]["Arn"]
    assert headed.get("SSEKMSKeyId") == aws_s3, (
        f"a header without a key id must use alias/aws/s3 ({aws_s3!r}), got "
        f"{headed.get('SSEKMSKeyId')!r}"
    )
    got = s3.get_object(Bucket=bucket, Key="headed.txt")
    body = got["Body"].read()
    assert body == b"headed", f"headed.txt read back {body!r}"
    assert got.get("ServerSideEncryption") == "aws:kms", f"GetObject reported {got!r}"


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
