"""sse-kms-put-object-under-an-asymmetric-or-hmac-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sse-kms-put-object-under-an-asymmetric-or-hmac-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "s3"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """S3 encrypts objects only under symmetric encryption KMS keys: a PutObject naming an RSA
    or an HMAC key for SSE-KMS is refused and leaves no object behind.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/symmetric-asymmetric.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-ssekmsasym-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_and_delete() -> None:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_empty_and_delete)

    for spec, usage in (("RSA_2048", "ENCRYPT_DECRYPT"), ("HMAC_256", "GENERATE_VERIFY_MAC")):
        key = kms.create_key(KeySpec=spec, KeyUsage=usage,
                             Description=ctx.unique_name("sim2real-behav-ssekmsasym-"))["KeyMetadata"]
        ctx.on_cleanup(lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
        name = f"under-{spec.lower()}.txt"
        try:
            got = s3.put_object(Bucket=bucket, Key=name, Body=b"payload",
                                ServerSideEncryption="aws:kms", SSEKMSKeyId=key["Arn"])
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            assert 400 <= status < 500, f"{spec} PutObject refused with HTTP {status}: {exc}"
        else:
            raise AssertionError(
                f"PutObject with SSE-KMS under a {spec} ({usage}) key succeeded "
                f"(SSEKMSKeyId {got.get('SSEKMSKeyId')!r}); S3 supports only symmetric encryption keys"
            )
        listed = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
        assert name not in listed, f"the refused PutObject still left {name!r} in the bucket"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
