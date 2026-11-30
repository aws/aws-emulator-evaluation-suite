"""copy-object-lowercase-sse-algorithm-rejected-and-writes-no-copy."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'copy-object-lowercase-sse-algorithm-rejected-and-writes-no-copy'
GROUP = 'encryption'
SERVICES = ['s3']

_BODY = b"ledger line 0001\nledger line 0002\n" * 64


def _remove_bucket(s3, bucket: str) -> None:
    """Delete all versions and delete markers, then the bucket; a missing bucket is not an error."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                     for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _denial(fn) -> tuple[str, str]:
    """Code and message of the error fn() raises; fn() succeeding is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"S3 accepted a request it should refuse: {answer!r}")


def _head_code(s3, bucket: str, key: str) -> str:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject naming the SSE algorithm 'aes256' in lowercase is refused and writes no copy;
    the exact value 'AES256' copies the same bytes and the copy reports SSE-S3.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpsse-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="in/ledger.txt", Body=_BODY)
    source = {"Bucket": bucket, "Key": "in/ledger.txt"}

    got = _denial(lambda: s3.copy_object(
        Bucket=bucket, Key="out/ledger.txt", CopySource=source, ServerSideEncryption="aes256"))
    assert got == ("InvalidArgument",
                   "The encryption method specified is not supported"), (
        f"CopyObject with ServerSideEncryption 'aes256' answered {got!r}"
    )
    absent = _head_code(s3, bucket, "out/ledger.txt")
    assert absent == "404", f"the refused copy left a destination object behind: {absent!r}"

    s3.copy_object(Bucket=bucket, Key="out/ledger.txt", CopySource=source,
                   ServerSideEncryption="AES256")
    head = s3.head_object(Bucket=bucket, Key="out/ledger.txt")
    assert head.get("ServerSideEncryption") == "AES256", (
        f"the copy reports ServerSideEncryption {head.get('ServerSideEncryption')!r}"
    )
    copied = s3.get_object(Bucket=bucket, Key="out/ledger.txt")["Body"].read()
    assert hashlib.sha256(copied).hexdigest() == hashlib.sha256(_BODY).hexdigest(), (
        f"the copy holds {len(copied)} bytes that differ from the {len(_BODY)}-byte source"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
