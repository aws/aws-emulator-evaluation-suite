"""annotation-on-sse-c-object-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-on-sse-c-object-rejected"
GROUP = "encryption"
SERVICES = ["s3"]

_SSEC_KEY_NAME = "sealed/customer-key.bin"
_PLAIN_KEY_NAME = "open/s3-managed.bin"
_SSEC_REFUSAL = (
    "InvalidRequest",
    "Adding metadata to object with CUSTOMER_MANAGED encryption is not supported",
)


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``; only NoSuchBucket counts as already gone."""
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            gone = s3.delete_objects(
                Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}
            )
            if gone.get("Errors"):
                raise RuntimeError(f"objects left behind in the bucket: {gone['Errors'][:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the annotation to be refused, but it was stored: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An object stored with a customer-provided key (SSE-C) cannot carry annotations, while an
    SSE-S3 object in the same bucket can; the refused annotation is never stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annssec-").lower()[:63]
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    # This bucket's own encryption configuration: SSE-S3 by default, SSE-C uploads allowed.
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
                    "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
                }
            ]
        },
    )

    key = hashlib.sha256(ctx.unique_name("customer-key-").encode()).digest()
    ssec = {
        "SSECustomerAlgorithm": "AES256",
        "SSECustomerKey": base64.b64encode(key).decode(),
        "SSECustomerKeyMD5": base64.b64encode(hashlib.md5(key).digest()).decode(),
    }
    sealed = s3.put_object(Bucket=bucket, Key=_SSEC_KEY_NAME, Body=b"sealed bytes", **ssec)
    assert sealed.get("SSECustomerAlgorithm") == "AES256", f"SSE-C PutObject answered {sealed!r}"
    opened = s3.put_object(Bucket=bucket, Key=_PLAIN_KEY_NAME, Body=b"open bytes")
    assert opened.get("ServerSideEncryption") == "AES256", f"SSE-S3 PutObject answered {opened!r}"

    # Positive control: the SSE-S3 neighbour takes the same annotation.
    s3.put_object_annotation(
        Bucket=bucket, Key=_PLAIN_KEY_NAME, AnnotationName="review", AnnotationPayload=b"ok"
    )
    payload = s3.get_object_annotation(
        Bucket=bucket, Key=_PLAIN_KEY_NAME, AnnotationName="review"
    )["AnnotationPayload"].read()
    assert payload == b"ok", f"the SSE-S3 object's annotation read back {payload!r}"

    got = _refusal(
        lambda: s3.put_object_annotation(
            Bucket=bucket, Key=_SSEC_KEY_NAME, AnnotationName="review", AnnotationPayload=b"ok"
        )
    )
    assert got == _SSEC_REFUSAL, f"annotating the SSE-C object was refused with {got!r}"

    listed = s3.list_object_annotations(Bucket=bucket, Key=_SSEC_KEY_NAME)
    names = [a["AnnotationName"] for a in listed.get("Annotations", [])]
    assert not names, f"the SSE-C object lists annotations {names!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
