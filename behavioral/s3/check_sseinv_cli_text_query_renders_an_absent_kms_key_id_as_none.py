"""sseinv-cli-text-query-renders-an-absent-kms-key-id-as-none."""

from __future__ import annotations

import subprocess
import sys

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "sseinv-cli-text-query-renders-an-absent-kms-key-id-as-none"
GROUP = "encryption-inventory"
SERVICES = ["s3"]

#: The JMESPath projected per bucket: the default rule's algorithm and key id.
_QUERY = ("ServerSideEncryptionConfiguration.Rules[0]"
          ".ApplyServerSideEncryptionByDefault.[SSEAlgorithm,KMSMasterKeyID]")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CLI ``get-bucket-encryption --output text`` prints ``None`` for an absent KMS key id
    (aws:kms without a key, SSE-S3) and the key id when set, each line matching the SDK's view.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketEncryption.html
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-sseinv-cli-")
    kms = ctx.client("kms")
    key_arn = kms.create_key(Description=tok)["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))
    plan = {
        f"{tok}-awskms": ("aws:kms", None, "aws:kms\tNone"),
        f"{tok}-key": ("aws:kms", key_arn, f"aws:kms\t{key_arn}"),
        f"{tok}-aes": (None, None, "AES256\tNone"),
    }
    for bucket, (algorithm, key_id, _) in plan.items():
        _make_bucket(ctx, bucket)
        if algorithm:
            _set_default(s3, bucket, algorithm, key_id)

    for bucket, (_, _, want) in plan.items():
        proc = subprocess.run(
            ["aws", "s3api", "get-bucket-encryption", "--bucket", bucket,
             "--query", _QUERY, "--output", "text"],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert proc.returncode == 0, f"aws s3api failed for {bucket}: {proc.stderr[-400:]!r}"
        assert proc.stdout.strip("\n") == want, (
            f"{bucket}: the CLI printed {proc.stdout!r}, want {want!r}"
        )
        sdk = _default_rule(s3, bucket)["ApplyServerSideEncryptionByDefault"]
        sdk_line = f"{sdk['SSEAlgorithm']}\t{sdk.get('KMSMasterKeyID', 'None')}"
        assert sdk_line == want, f"{bucket}: the SDK view {sdk!r} disagrees with the CLI"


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
