"""annotation-put-with-a-wrong-xxhash3-digest-rejected-then-the-right-one-returned."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-put-with-a-wrong-xxhash3-digest-rejected-then-the-right-one-returned"
GROUP = "annotations"
SERVICES = ["s3"]

_PARENT = b"batch 42: 118 widgets inspected, 3 rejected\n"
_LABEL = "qa.review"
_NOTE = b'{"reviewer": "line-b", "outcome": "pass", "rework": 0}'


def _xxh3(data: bytes) -> str:
    """Base64 of the 64-bit XXH3 digest of ``data``, the form S3 takes in ChecksumXXHASH3."""
    return base64.b64encode(XXHash.compute_xxhash3_64(data)).decode()


def _refusal(call):
    """The ClientError ``call`` raises; a success fails the check, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete each object left in ``bucket`` and then the bucket; a missing bucket is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation whose XXHASH3 digest does not match its payload is refused and nothing is stored;
    the same payload with its true XXH3-64 digest is accepted, and the put and a checksum-mode read
    both return that digest.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annxh3-")
    params = {"Bucket": bucket}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region names itself.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "lots/batch-42.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=_PARENT)

    right = _xxh3(_NOTE)
    wrong = _xxh3(_NOTE + b" ")
    assert wrong != right, "the altered payload hashed to the same XXH3 digest"

    exc = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=_LABEL, AnnotationPayload=_NOTE,
        ChecksumAlgorithm="XXHASH3", ChecksumXXHASH3=wrong,
    ))
    code = exc.response["Error"].get("Code")
    message = exc.response["Error"].get("Message")
    assert (code, message) == (
        "BadDigest", "The XXHASH3 you specified did not match the calculated checksum."
    ), f"a mismatched XXHASH3 digest answered {(code, message)!r}"
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"the BadDigest refusal answered HTTP {status}, expected 400"

    names = [a["AnnotationName"]
             for a in s3.list_object_annotations(Bucket=bucket, Key=key).get("Annotations", [])]
    assert names == [], f"the refused put still left annotations {names!r} on the object"

    put = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=_LABEL, AnnotationPayload=_NOTE,
        ChecksumAlgorithm="XXHASH3", ChecksumXXHASH3=right,
    )
    assert put.get("ChecksumXXHASH3") == right, (
        f"the accepted put returned ChecksumXXHASH3 {put.get('ChecksumXXHASH3')!r}, "
        f"expected the payload's XXH3-64 {right!r}"
    )

    read = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=_LABEL, ChecksumMode="ENABLED")
    body = read["AnnotationPayload"].read()
    assert body == _NOTE, f"the stored annotation reads back as {body!r}, expected {_NOTE!r}"
    assert read.get("ChecksumXXHASH3") == right, (
        f"a checksum-mode read returned ChecksumXXHASH3 {read.get('ChecksumXXHASH3')!r}, "
        f"expected {right!r}"
    )
    assert _xxh3(body) == read.get("ChecksumXXHASH3"), (
        "the digest S3 reports does not hash the bytes it returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
