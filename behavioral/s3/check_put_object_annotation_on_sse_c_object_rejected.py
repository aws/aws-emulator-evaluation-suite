"""put-object-annotation-on-sse-c-object-rejected."""
from __future__ import annotations

import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-annotation-on-sse-c-object-rejected"
GROUP = "annotations"
SERVICES = ["s3"]

_SSE_C_REFUSAL = (
    400,
    "InvalidRequest",
    "Adding metadata to object with CUSTOMER_MANAGED encryption is not supported",
)
_NO_ANNOTATION = ("NoSuchAnnotation", "The specified annotation does not exist.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on ``not_found`` codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _names(s3, bucket, key):
    """Annotation names ListObjectAnnotations reports for ``key``, every page."""
    names, token = [], None
    while True:
        page = s3.list_object_annotations(
            Bucket=bucket, Key=key, **({"ContinuationToken": token} if token else {}))
        names.extend(a["AnnotationName"] for a in page.get("Annotations", []))
        token = page.get("NextContinuationToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An object stored with SSE-C cannot carry an annotation: PutObjectAnnotation is refused and
    stores nothing, while an SSE-S3 neighbour and the same key rewritten without SSE-C accept it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/blocking-unblocking-s3-c-encryption-gpb.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annssec-")
    create = {"Bucket": bucket}
    # us-east-1 is CreateBucket's default Region and refuses a LocationConstraint naming it.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    # New general purpose buckets block SSE-C uploads; this bucket opts back in.
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
        "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
    }]})

    customer_key = os.urandom(32)
    sealed, plain = "intake/sealed-scan.txt", "intake/open-scan.txt"
    s3.put_object(Bucket=bucket, Key=plain, Body=b"open scan body")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=plain), "NoSuchKey"))
    stored = s3.put_object(Bucket=bucket, Key=sealed, Body=b"sealed scan body",
                           SSECustomerAlgorithm="AES256", SSECustomerKey=customer_key)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=sealed), "NoSuchKey"))
    assert stored.get("SSECustomerAlgorithm") == "AES256", (
        f"the sealed object was not stored with SSE-C: {stored.get('SSECustomerAlgorithm')!r}")

    note = b'{"reviewed": true, "by": "intake-desk"}'
    accepted = s3.put_object_annotation(
        Bucket=bucket, Key=plain, AnnotationName="review", AnnotationPayload=note)
    assert accepted.get("ServerSideEncryption") == "AES256", (
        f"the SSE-S3 neighbour's annotation reported encryption {accepted.get('ServerSideEncryption')!r}")
    read = s3.get_object_annotation(Bucket=bucket, Key=plain, AnnotationName="review")
    payload = read["AnnotationPayload"].read()
    assert payload == note, f"the SSE-S3 neighbour's annotation read back as {payload!r}"

    got = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=sealed, AnnotationName="review", AnnotationPayload=note))
    assert got == _SSE_C_REFUSAL, (
        f"annotating the SSE-C object was answered {got!r}, expected {_SSE_C_REFUSAL!r}")

    listed = _names(s3, bucket, sealed)
    assert listed == [], f"the refused annotation is listed on the SSE-C object: {listed!r}"
    missing = _refusal(lambda: s3.get_object_annotation(
        Bucket=bucket, Key=sealed, AnnotationName="review"))[1:]
    assert missing == _NO_ANNOTATION, f"reading the refused annotation gave {missing!r}"

    # Rewriting the key without SSE-C removes the one thing that was refused.
    s3.put_object(Bucket=bucket, Key=sealed, Body=b"sealed scan body")
    retried = s3.put_object_annotation(
        Bucket=bucket, Key=sealed, AnnotationName="review", AnnotationPayload=note)
    assert retried.get("AnnotationName") == "review", f"the retried annotation answered {retried!r}"
    listed = _names(s3, bucket, sealed)
    assert listed == ["review"], f"after the rewrite the object lists annotations {listed!r}"
    assert _names(s3, bucket, plain) == ["review"], "the SSE-S3 neighbour lost its annotation"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
