"""head-object-of-a-key-with-only-an-open-multipart-upload-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "head-object-of-a-key-with-only-an-open-multipart-upload-rejected"
GROUP = "multipart-visibility"
SERVICES = ["s3"]

_PART = b"quarterly-ledger-part-one;" * 40
_HEAD_MISSING = ("404", "Not Found", 404)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """The (code, message, HTTP status) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code", ""), err.get("Message", ""), status
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    """Abort every open upload and delete every object, so the bucket can go."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])


def _open_uploads(s3, bucket: str, key: str, upload_id: str) -> list:
    """The open upload ids on ``key``, read until the new upload lists (bounded)."""
    ids: list = []
    for _ in range(10):
        uploads = s3.list_multipart_uploads(Bucket=bucket, Prefix=key).get("Uploads", [])
        ids = [u["UploadId"] for u in uploads if u["Key"] == key]
        if upload_id in ids:
            return ids
        time.sleep(2)
    return ids


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A key whose only bytes sit in an open multipart upload is not an object: HEAD answers 404
    and GET NoSuchKey until the upload completes, then HEAD serves the assembled part.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-mpuhead-").lower()
    cfg = {}
    if ctx.region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint
        cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "ledgers/q3/summary.csv"
    sibling = "ledgers/q3/index.txt"
    s3.put_object(Bucket=bucket, Key=sibling, Body=b"index")
    sibling_head = s3.head_object(Bucket=bucket, Key=sibling)
    assert sibling_head["ContentLength"] == len(b"index"), (
        f"HEAD of a written sibling reported length {sibling_head['ContentLength']!r}, expected 5"
    )

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    assert isinstance(upload_id, str) and upload_id.strip(), f"UploadId was {upload_id!r}"
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                          Body=_PART)["ETag"]

    got = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert got == _HEAD_MISSING, f"HEAD of a key with only an open upload gave {got!r}"
    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert got == ("NoSuchKey", "The specified key does not exist.", 404), (
        f"GET of a key with only an open upload gave {got!r}"
    )
    listed = s3.list_objects_v2(Bucket=bucket, Prefix="ledgers/q3/")
    names = sorted(o["Key"] for o in listed.get("Contents", []))
    assert names == [sibling], f"the listing under the prefix held {names!r}, expected only the sibling"
    open_ids = _open_uploads(s3, bucket, key, upload_id)
    assert open_ids == [upload_id], f"open uploads on the key were {len(open_ids)}, expected the one"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]},
    )
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == len(_PART), (
        f"HEAD after completion reported length {head['ContentLength']!r}, expected {len(_PART)}"
    )
    assert head["ETag"].strip('"').endswith("-1"), (
        f"HEAD after completion carried ETag {head['ETag']!r}, expected a one-part multipart ETag"
    )
    part = s3.head_object(Bucket=bucket, Key=key, PartNumber=1)
    assert part.get("PartsCount") == 1, f"HEAD of part 1 reported PartsCount {part.get('PartsCount')!r}"
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _PART, f"GET after completion returned {len(body)} bytes, not the uploaded part"

    s3.delete_object(Bucket=bucket, Key=key)
    got = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert got == _HEAD_MISSING, f"HEAD after the object was deleted gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
