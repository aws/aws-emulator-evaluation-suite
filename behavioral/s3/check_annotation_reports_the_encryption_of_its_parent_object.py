"""annotation-reports-the-encryption-of-its-parent-object."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-reports-the-encryption-of-its-parent-object"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation takes its parent object's server-side encryption: one on an SSE-KMS object
    reports aws:kms and one on an object stored with the SSE-S3 default reports AES256.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annenc-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    # No key id: the object is encrypted under the AWS managed key for S3.
    s3.put_object(Bucket=bucket, Key="vault/kms.txt", Body=b"sealed", ServerSideEncryption="aws:kms")
    s3.put_object(Bucket=bucket, Key="vault/default.txt", Body=b"plain default")

    expected = {"vault/kms.txt": "aws:kms", "vault/default.txt": "AES256"}
    for key, sse in expected.items():
        head = s3.head_object(Bucket=bucket, Key=key).get("ServerSideEncryption")
        assert head == sse, f"object {key!r} is stored with {head!r}, expected {sse!r}"

        put = s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName="custody", AnnotationPayload=f"held: {key}".encode()
        )
        assert put.get("ServerSideEncryption") == sse, (
            f"PutObjectAnnotation on {key!r} reported {put.get('ServerSideEncryption')!r}, "
            f"expected the parent's {sse!r}"
        )

        got = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="custody")
        body = got["AnnotationPayload"].read()
        assert body == f"held: {key}".encode(), f"annotation on {key!r} returned {body!r}"
        assert got.get("ServerSideEncryption") == sse, (
            f"GetObjectAnnotation on {key!r} reported {got.get('ServerSideEncryption')!r}, "
            f"expected the parent's {sse!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
