"""s3-default-encryption-change-applies-only-to-objects-written-after-it."""

from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "s3-default-encryption-change-applies-only-to-objects-written-after-it"
GROUP = "encryption"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Replacing an SSE-KMS bucket default with SSE-S3 (DeleteBucketEncryption) re-encrypts nothing:
    an object written before keeps aws:kms, its key and bucket key, and only later writes are AES256.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, "sim2real-encnew-")
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]})

    s3.put_object(Bucket=bucket, Key="before.txt", Body=b"written under SSE-KMS")
    before = s3.head_object(Bucket=bucket, Key="before.txt")
    key_id = before.get("SSEKMSKeyId") or ""
    key_arn = rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(key_arn, key_id), f"the SSE-KMS object must name a key ARN; got {key_id!r}"
    assert (before.get("ServerSideEncryption"), before.get("BucketKeyEnabled")) == ("aws:kms", True), (
        f"the object written under the KMS default must be aws:kms with a bucket key; got "
        f"{(before.get('ServerSideEncryption'), before.get('BucketKeyEnabled'))!r}"
    )

    s3.delete_bucket_encryption(Bucket=bucket)
    rule = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
    assert rule["ApplyServerSideEncryptionByDefault"] == {"SSEAlgorithm": "AES256"}, (
        f"the bucket default must now be SSE-S3; got {rule!r}"
    )

    s3.put_object(Bucket=bucket, Key="after.txt", Body=b"written under SSE-S3")
    after = s3.head_object(Bucket=bucket, Key="after.txt")
    assert after.get("ServerSideEncryption") == "AES256" and "SSEKMSKeyId" not in after, (
        f"a write after the change must be SSE-S3 with no key id; got "
        f"{(after.get('ServerSideEncryption'), after.get('SSEKMSKeyId'))!r}"
    )

    again = s3.head_object(Bucket=bucket, Key="before.txt")
    got = (again.get("ServerSideEncryption"), again.get("SSEKMSKeyId"), again.get("BucketKeyEnabled"))
    assert got == ("aws:kms", key_id, True), (
        f"changing the default must not re-encrypt the existing object; it now reports {got!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="before.txt")["Body"].read()
    assert body == b"written under SSE-KMS", f"the SSE-KMS object must still decrypt; got {body!r}"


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
