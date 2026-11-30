"""sseinv-kms-master-key-id-with-an-aes256-default-rejected."""

from __future__ import annotations

import sys

from behavioral_harness import tags

CHECK = "sseinv-kms-master-key-id-with-an-aes256-default-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_KEY_WITH_AES_MSG = (
    'a KMSMasterKeyID is not applicable if the default sse algorithm is not aws:kms '
    'or aws:kms:dsse'
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AES256 default that also names a KMS key id is InvalidArgument and leaves the
    stored rule unchanged, while the same key id is accepted beside aws:kms.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketEncryption.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-mix-"))

    kms = ctx.client("kms")
    key_arn = kms.create_key(Description=bucket)["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))
    # positive control: the key id is accepted beside aws:kms
    _set_default(s3, bucket, "aws:kms", key_arn)
    before = _default_rule(s3, bucket)
    assert before["ApplyServerSideEncryptionByDefault"] == {
        "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn}, f"control: {before!r}"

    code, message = _error(lambda: _set_default(s3, bucket, "AES256", key_arn))
    assert code == "InvalidArgument", (
        f"a KMSMasterKeyID beside AES256 must be InvalidArgument, got {code!r}"
    )
    assert message == _KEY_WITH_AES_MSG, (
        f"the InvalidArgument refusal must carry the exact message {_KEY_WITH_AES_MSG!r}; "
        f"got {message!r}"
    )
    assert _default_rule(s3, bucket) == before, "the refused put changed the stored rule"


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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
