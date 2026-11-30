"""sseinv-default-change-applies-only-to-objects-written-after-it."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-default-change-applies-only-to-objects-written-after-it"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each object keeps the default that was live when it was written, across repeated flips:
    an aws:kms object keeps its key ARN after the bucket reverts to AES256, and a later write
    under AES256 does not touch it.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-switch-"))

    s3.put_object(Bucket=bucket, Key="s3.txt", Body=b"s3")

    _set_default(s3, bucket, "aws:kms")
    to_kms = _default_rule(s3, bucket)["ApplyServerSideEncryptionByDefault"]
    assert to_kms["SSEAlgorithm"] == "aws:kms", f"the switched rule reads back {to_kms!r}"
    s3.put_object(Bucket=bucket, Key="kms.txt", Body=b"kms")

    _set_default(s3, bucket, "AES256")
    back_to_s3 = _default_rule(s3, bucket)["ApplyServerSideEncryptionByDefault"]
    assert back_to_s3 == {"SSEAlgorithm": "AES256"}, f"the reverted rule reads back {back_to_s3!r}"
    s3.put_object(Bucket=bucket, Key="s3-again.txt", Body=b"s3 again")

    s3_obj = s3.head_object(Bucket=bucket, Key="s3.txt")
    kms_obj = s3.head_object(Bucket=bucket, Key="kms.txt")
    s3_again = s3.head_object(Bucket=bucket, Key="s3-again.txt")
    assert s3_obj.get("ServerSideEncryption") == "AES256", (
        f"the object written before any switch must stay AES256, got {s3_obj!r}"
    )
    assert "SSEKMSKeyId" not in s3_obj, f"an SSE-S3 object must carry no key id, got {s3_obj!r}"
    assert kms_obj.get("ServerSideEncryption") == "aws:kms", f"kms.txt reported {kms_obj!r}"
    key_arn = kms_obj.get("SSEKMSKeyId", "")
    assert ":key/" in key_arn, f"kms.txt names no key ARN: {kms_obj!r}"
    assert s3_again.get("ServerSideEncryption") == "AES256", (
        f"a write after reverting to SSE-S3 must be AES256, not stay aws:kms, got {s3_again!r}"
    )
    assert "SSEKMSKeyId" not in s3_again, f"s3-again.txt must carry no key id, got {s3_again!r}"

    # the revert to AES256 must not have reached back and re-encrypted kms.txt
    kms_again = s3.head_object(Bucket=bucket, Key="kms.txt")
    assert kms_again.get("ServerSideEncryption") == "aws:kms", (
        f"kms.txt must stay aws:kms across the later revert, got {kms_again!r}"
    )
    assert kms_again.get("SSEKMSKeyId") == key_arn, (
        f"kms.txt must keep naming the same key, got {kms_again.get('SSEKMSKeyId')!r} vs {key_arn!r}"
    )

    for key, want in (("s3.txt", b"s3"), ("kms.txt", b"kms"), ("s3-again.txt", b"s3 again")):
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body == want, f"{key} read back {body!r}"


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
