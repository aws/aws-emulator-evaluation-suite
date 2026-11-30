"""annotation-put-with-a-wrong-xxhash64-rejected."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-put-with-a-wrong-xxhash64-rejected"
GROUP = "annotations"
SERVICES = ["s3"]

_NAME = "review-status"


def _gone_ok(undo, *gone: str):
    """Wrap ``undo`` so only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drain_and_delete(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """S3 recomputes an annotation's XXHASH64 and refuses a payload whose stated digest is another
    payload's, storing nothing; the same payload with its own digest is accepted and kept.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annbad-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: _drain_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "docs/contract.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"clause 1: the parties agree\n")

    payload = b'{"status": "approved", "reviewer": "team-a"}'
    decoy = b'{"status": "rejected", "reviewer": "team-a"}'
    wrong = base64.b64encode(XXHash.compute_xxhash64(decoy)).decode()
    right = base64.b64encode(XXHash.compute_xxhash64(payload)).decode()
    assert wrong != right, "the decoy payload hashed to the same XXHASH64 as the real one"

    got = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=_NAME, AnnotationPayload=payload,
        ChecksumAlgorithm="XXHASH64", ChecksumXXHASH64=wrong,
    ))
    want = ("BadDigest", "The XXHASH64 you specified did not match the calculated checksum.")
    assert got == want, f"a mismatched XXHASH64 was answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=_NAME))
    assert absent == ("NoSuchAnnotation", "The specified annotation does not exist."), (
        f"after the refused write GetObjectAnnotation answered {absent!r}"
    )
    listed = s3.list_object_annotations(Bucket=bucket, Key=key).get("Annotations", [])
    assert listed == [], f"the refused write left annotations {[a['AnnotationName'] for a in listed]!r}"

    s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=_NAME, AnnotationPayload=payload,
        ChecksumAlgorithm="XXHASH64", ChecksumXXHASH64=right,
    )
    kept = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=_NAME, ChecksumMode="ENABLED")
    body = kept["AnnotationPayload"].read()
    assert body == payload, f"the accepted annotation reads back {body!r}, expected {payload!r}"
    assert kept.get("ChecksumXXHASH64") == right, (
        f"the accepted annotation reports ChecksumXXHASH64 {kept.get('ChecksumXXHASH64')!r}, "
        f"expected {right!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
