"""sseinv-kms-default-without-key-id-resolves-to-the-aws-managed-s3-key."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-kms-default-without-key-id-resolves-to-the-aws-managed-s3-key"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:happy-path", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An aws:kms default with no key id is stored without a KMS key id, and objects written
    under it name the AWS-managed key behind alias/aws/s3 and read back byte for byte.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-awskey-"))

    _set_default(s3, bucket, "aws:kms")
    rule = _default_rule(s3, bucket)
    by_default = rule["ApplyServerSideEncryptionByDefault"]
    assert by_default["SSEAlgorithm"] == "aws:kms", f"stored rule is {rule!r}"
    assert "KMSMasterKeyID" not in by_default, (
        f"no key id was set, so none may appear in the stored rule: {by_default!r}"
    )
    assert rule.get("BucketKeyEnabled") is False, (
        f"BucketKeyEnabled was omitted and must default to False, got {rule!r}"
    )

    body = b"Name,Age,City\nJohn,25,New York\n"
    put = s3.put_object(Bucket=bucket, Key="sample.csv", Body=body)
    assert put.get("ServerSideEncryption") == "aws:kms", (
        f"PutObject under an aws:kms default reported {put.get('ServerSideEncryption')!r}"
    )
    head = s3.head_object(Bucket=bucket, Key="sample.csv")
    key_arn = head.get("SSEKMSKeyId", "")
    assert head.get("ServerSideEncryption") == "aws:kms", f"HeadObject reported {head!r}"
    assert key_arn.startswith("arn:") and ":key/" in key_arn, (
        f"the object must name the concrete key ARN it was encrypted under, got {key_arn!r}"
    )
    assert put.get("SSEKMSKeyId") == key_arn, (
        f"PutObject named key {put.get('SSEKMSKeyId')!r}, HeadObject names {key_arn!r}"
    )

    meta = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert meta["KeyManager"] == "AWS", (
        f"the key behind an aws:kms default without a key id must be AWS-managed, got "
        f"KeyManager={meta['KeyManager']!r}"
    )
    assert meta["KeyState"] == "Enabled" and meta["KeySpec"] == "SYMMETRIC_DEFAULT", (
        f"the AWS-managed S3 key must be an enabled symmetric key, got {meta!r}"
    )
    aliases = [a["AliasName"] for a in kms.list_aliases(KeyId=key_arn)["Aliases"]]
    assert aliases == ["alias/aws/s3"], f"the object's key carries aliases {aliases!r}"
    via_alias = kms.describe_key(KeyId="alias/aws/s3")["KeyMetadata"]["Arn"]
    assert via_alias == key_arn, (
        f"alias/aws/s3 resolves to {via_alias!r}, the object was encrypted under {key_arn!r}"
    )

    got = s3.get_object(Bucket=bucket, Key="sample.csv")
    assert got["Body"].read() == body, "the SSE-KMS object did not read back byte for byte"
    assert got.get("SSEKMSKeyId") == key_arn, (
        f"GetObject names key {got.get('SSEKMSKeyId')!r}, HeadObject named {key_arn!r}"
    )


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket must carry NO LocationConstraint.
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
