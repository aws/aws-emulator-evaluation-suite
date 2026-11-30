"""sseinv-bucket-key-flag-surfaces-on-objects-only-when-enabled."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-bucket-key-flag-surfaces-on-objects-only-when-enabled"
GROUP = "default-encryption"
SERVICES = ["kms", "s3"]


@tags("axis:happy-path", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """BucketKeyEnabled round-trips on the rule, and an object reports it only when it was on.

    An object written with the bucket key OFF omits BucketKeyEnabled entirely, one written with it
    ON reports True, and flipping the rule afterward does not rewrite the earlier object.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-bk-"))

    _set_default(s3, bucket, "aws:kms", bucket_key=False)
    off_rule = _default_rule(s3, bucket)
    assert off_rule.get("BucketKeyEnabled") is False, f"the off rule reads back {off_rule!r}"
    s3.put_object(Bucket=bucket, Key="off.txt", Body=b"off")
    off = s3.head_object(Bucket=bucket, Key="off.txt")
    assert off.get("ServerSideEncryption") == "aws:kms", f"off.txt: {off!r}"
    assert "BucketKeyEnabled" not in off, (
        f"an object written with the bucket key off must omit BucketKeyEnabled, got "
        f"{off.get('BucketKeyEnabled')!r}"
    )

    _set_default(s3, bucket, "aws:kms", bucket_key=True)
    rule = _default_rule(s3, bucket)
    assert rule.get("BucketKeyEnabled") is True, f"the flipped rule reads back {rule!r}"
    s3.put_object(Bucket=bucket, Key="on.txt", Body=b"on")
    on = s3.head_object(Bucket=bucket, Key="on.txt")
    assert on.get("BucketKeyEnabled") is True, f"on.txt must report the bucket key, got {on!r}"
    assert on.get("SSEKMSKeyId") == off.get("SSEKMSKeyId"), (
        f"both objects use the bucket's AWS-managed key: {off.get('SSEKMSKeyId')!r} vs "
        f"{on.get('SSEKMSKeyId')!r}"
    )

    again = s3.head_object(Bucket=bucket, Key="off.txt")
    assert "BucketKeyEnabled" not in again, "flipping the rule rewrote the earlier object"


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
    s3.put_bucket_tagging(
        Bucket=name,
        Tagging={"TagSet": [{"Key": "sim2real", "Value": "sseinv-bucket-key-flag"}]},
    )
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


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
