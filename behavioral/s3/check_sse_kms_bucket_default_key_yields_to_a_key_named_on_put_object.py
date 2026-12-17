"""sse-kms-bucket-default-key-yields-to-a-key-named-on-put-object."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sse-kms-bucket-default-key-yields-to-a-key-named-on-put-object"
GROUP = "default-encryption"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _key(ctx, kms, label: str) -> str:
    """A symmetric key of the check's own, scheduled for deletion after the bucket is gone."""
    arn = kms.create_key(Description=f"sim2real {CHECK} {label}",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda k=arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
                             "NotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/[0-9a-f-]{{36}}", arn), (
        f"CreateKey ({label}) returned an ARN that is not a key of this account and Region")
    return arn


def _sse(head: dict) -> tuple:
    return head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"), head.get("BucketKeyEnabled")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "plane:control")
def run(ctx) -> None:
    """GetBucketEncryption returns the SSE-KMS key and bucket key PutBucketEncryption set; a header-free
    upload is stored under that key, while an upload naming another key is stored under the named key
    with the bucket's S3 Bucket Key setting, and the bucket default is left as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    default_key = _key(ctx, kms, "default")
    named_key = _key(ctx, kms, "named")

    bucket = ctx.unique_name("sim2real-ssek-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    wanted = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": default_key},
              "BucketKeyEnabled": True}
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [wanted]})

    def _default_rule() -> dict:
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        assert len(rules) == 1, f"GetBucketEncryption returned {len(rules)} rules, expected 1"
        return rules[0]

    rule = _default_rule()
    by_default = rule["ApplyServerSideEncryptionByDefault"]
    assert by_default.get("SSEAlgorithm") == "aws:kms", f"the default algorithm read {by_default!r}"
    assert by_default.get("KMSMasterKeyID") == default_key, "the default KMS key did not read back as the ARN put"
    assert rule.get("BucketKeyEnabled") is True, f"BucketKeyEnabled read {rule.get('BucketKeyEnabled')!r}"

    plain = b"written without encryption headers"
    s3.put_object(Bucket=bucket, Key="plain.bin", Body=plain)
    plain_sse = _sse(s3.head_object(Bucket=bucket, Key="plain.bin"))
    assert plain_sse == ("aws:kms", default_key, True), (
        f"a header-free upload is stored as (algorithm, key is default, bucket key) = "
        f"{(plain_sse[0], plain_sse[1] == default_key, plain_sse[2])!r}")

    named = b"written naming another key"
    s3.put_object(Bucket=bucket, Key="named.bin", Body=named,
                  ServerSideEncryption="aws:kms", SSEKMSKeyId=named_key)
    named_sse = _sse(s3.head_object(Bucket=bucket, Key="named.bin"))
    assert named_sse == ("aws:kms", named_key, True), (
        f"an upload naming a key is stored as (algorithm, key is named, key is default, bucket key) = "
        f"{(named_sse[0], named_sse[1] == named_key, named_sse[1] == default_key, named_sse[2])!r}")

    assert s3.get_object(Bucket=bucket, Key="plain.bin")["Body"].read() == plain, "plain.bin did not read back"
    assert s3.get_object(Bucket=bucket, Key="named.bin")["Body"].read() == named, "named.bin did not read back"
    after = _default_rule()
    assert after == rule, f"the bucket default changed after an upload naming its own key: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
