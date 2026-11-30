"""annotation-put-rejected-for-a-mismatched-sha256."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-put-rejected-for-a-mismatched-sha256"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """S3 verifies an annotation payload against the SHA256 it is sent with: a digest of other bytes
    is refused with BadDigest and stores nothing, while the true digest of the same payload is kept.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annbad-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    key = "reports/q3.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"region,total\nwest,12\n")
    payload = b"approved by the finance reviewer"

    control = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="approval-copy", AnnotationPayload=payload,
        ChecksumSHA256=_sha256(payload),
    )
    assert control.get("ChecksumSHA256") == _sha256(payload), (
        f"the control annotation echoed ChecksumSHA256={control.get('ChecksumSHA256')!r}"
    )

    wrong = _sha256(payload + b".")
    got = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="approval", AnnotationPayload=payload,
        ChecksumSHA256=wrong,
    ))
    assert got == ("BadDigest", "The SHA256 you specified did not match the calculated checksum."), (
        f"a payload sent with the SHA256 of other bytes was answered {got!r}"
    )

    absent = _refusal(lambda: s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="approval"
    ))
    assert absent == ("NoSuchAnnotation", "The specified annotation does not exist."), (
        f"reading the refused annotation gave {absent!r}"
    )
    names = {a["AnnotationName"] for a in
             s3.list_object_annotations(Bucket=bucket, Key=key).get("Annotations", [])}
    assert names == {"approval-copy"}, f"after the refusal the object lists annotations {names!r}"

    s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="approval", AnnotationPayload=payload,
        ChecksumSHA256=_sha256(payload),
    )
    stored = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="approval", ChecksumMode="ENABLED"
    )
    body = stored["AnnotationPayload"].read()
    assert body == payload, f"the retried annotation returned {body!r}, expected {payload!r}"
    assert stored.get("ChecksumSHA256") == _sha256(payload), (
        f"the retried annotation reports ChecksumSHA256={stored.get('ChecksumSHA256')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
