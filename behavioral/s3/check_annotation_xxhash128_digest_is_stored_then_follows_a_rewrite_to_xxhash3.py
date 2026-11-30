"""annotation-xxhash128-digest-is-stored-then-follows-a-rewrite-to-xxhash3."""
from __future__ import annotations

import base64
import json

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-xxhash128-digest-is-stored-then-follows-a-rewrite-to-xxhash3"
GROUP = "annotations"
SERVICES = ["s3"]

_OBJECT = b"frame-0001 raw sensor capture\n" * 8
_NAME = "inference.labels"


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation written with an XXHASH128 digest returns that digest and its payload; rewriting it
    with XXHASH3 replaces both, and neither write changes the parent object's ETag.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annxx-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: _drain_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "captures/frame-0001.bin"
    etag = s3.put_object(Bucket=bucket, Key=key, Body=_OBJECT)["ETag"]

    first = json.dumps({"labels": ["vehicle", "pedestrian"], "model": "v1"}).encode()
    first_digest = base64.b64encode(XXHash.compute_xxhash3_128(first)).decode()
    put = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=_NAME, AnnotationPayload=first,
        ChecksumAlgorithm="XXHASH128", ChecksumXXHASH128=first_digest,
    )
    assert put.get("ChecksumXXHASH128") == first_digest, (
        f"PutObjectAnnotation answered ChecksumXXHASH128 {put.get('ChecksumXXHASH128')!r}, "
        f"expected {first_digest!r}"
    )

    got = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=_NAME, ChecksumMode="ENABLED")
    body = got["AnnotationPayload"].read()
    assert body == first, f"GetObjectAnnotation returned payload {body!r}, expected {first!r}"
    assert got.get("ChecksumXXHASH128") == first_digest, (
        f"the stored annotation reports ChecksumXXHASH128 {got.get('ChecksumXXHASH128')!r}, "
        f"expected {first_digest!r}"
    )

    second = json.dumps({"labels": ["cyclist"], "model": "v2", "confidence": 0.91}).encode()
    second_digest = base64.b64encode(XXHash.compute_xxhash3_64(second)).decode()
    s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=_NAME, AnnotationPayload=second,
        ChecksumAlgorithm="XXHASH3", ChecksumXXHASH3=second_digest,
    )
    again = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=_NAME, ChecksumMode="ENABLED")
    body = again["AnnotationPayload"].read()
    assert body == second, f"after the rewrite the payload is {body!r}, expected {second!r}"
    assert again.get("ChecksumXXHASH3") == second_digest, (
        f"after the rewrite ChecksumXXHASH3 is {again.get('ChecksumXXHASH3')!r}, expected {second_digest!r}"
    )
    assert "ChecksumXXHASH128" not in again, (
        f"the rewritten annotation still reports the old XXHASH128 {again.get('ChecksumXXHASH128')!r}"
    )

    listed = s3.list_object_annotations(Bucket=bucket, Key=key)["Annotations"]
    entries = [(a["AnnotationName"], a["Size"]) for a in listed]
    assert entries == [(_NAME, len(second))], (
        f"ListObjectAnnotations shows {entries!r}, expected one entry of {len(second)} bytes"
    )
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ETag"] == etag, f"annotating changed the object's ETag from {etag!r} to {head['ETag']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
