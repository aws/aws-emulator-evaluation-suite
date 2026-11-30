"""upload-part-copy-range-etag-is-the-md5-of-the-copied-bytes-and-feeds-the-composite-etag."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-range-etag-is-the-md5-of-the-copied-bytes-and-feeds-the-composite-etag"
GROUP = "multipart"
SERVICES = ["s3"]

_MIB = 1024 * 1024


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain_bucket(s3, bucket: str) -> None:
    """Abort open uploads, remove the objects, then remove the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A part copied from a byte range gets the MD5 of those bytes as its ETag, and completing with
    each part's number and ETag yields the composite MD5-of-MD5s ETag over the assembled bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rangecopy-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_bucket(s3, b), "NoSuchBucket"))

    origin = bytes((i * 13 + 5) % 241 for i in range(7 * _MIB))
    s3.put_object(Bucket=bucket, Key="origin.bin", Body=origin)

    target = "joined.bin"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=target)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda u=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=target, UploadId=u),
        "NoSuchUpload",
    ))

    # The copied range starts mid-object, so its digest differs from the source's own ETag.
    first, last = _MIB, 6 * _MIB - 1
    window = origin[first : last + 1]
    copy = s3.upload_part_copy(
        Bucket=bucket, Key=target, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": "origin.bin"},
        CopySourceRange=f"bytes={first}-{last}",
    )["CopyPartResult"]
    want_copy_etag = f'"{hashlib.md5(window).hexdigest()}"'
    assert copy["ETag"] == want_copy_etag, (
        f"the copied part's ETag is {copy['ETag']!r}, expected the MD5 of the copied range "
        f"{want_copy_etag!r}"
    )

    trailer = b"closing-bytes-of-the-object"
    up = s3.upload_part(Bucket=bucket, Key=target, UploadId=upload_id, PartNumber=2, Body=trailer)
    assert up["ETag"] == f'"{hashlib.md5(trailer).hexdigest()}"', (
        f"the uploaded part's ETag is {up['ETag']!r}, expected the MD5 of its body"
    )

    listed = s3.list_parts(Bucket=bucket, Key=target, UploadId=upload_id)["Parts"]
    seen = [(p["PartNumber"], p["ETag"], p["Size"]) for p in listed]
    assert seen == [(1, want_copy_etag, len(window)), (2, up["ETag"], len(trailer))], (
        f"ListParts returned {seen!r}, expected the copied range and the trailer with their "
        f"ETags and sizes"
    )

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=target, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": copy["ETag"]}, {"PartNumber": 2, "ETag": up["ETag"]},
        ]},
    )
    digests = hashlib.md5(window).digest() + hashlib.md5(trailer).digest()
    want_etag = f'"{hashlib.md5(digests).hexdigest()}-2"'
    assert done["ETag"] == want_etag, (
        f"the completed object's ETag is {done['ETag']!r}, expected the composite {want_etag!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=target)
    assert (head["ETag"], head["ContentLength"]) == (want_etag, len(window) + len(trailer)), (
        f"HeadObject reports ETag {head['ETag']!r} and {head['ContentLength']} bytes, expected "
        f"{want_etag!r} and {len(window) + len(trailer)}"
    )
    part_one = s3.get_object(Bucket=bucket, Key=target, PartNumber=1)
    body = part_one["Body"].read()
    assert (body == window, part_one.get("PartsCount")) == (True, 2), (
        f"GetObject PartNumber=1 returned {len(body)} bytes (match={body == window}) and "
        f"PartsCount {part_one.get('PartsCount')!r}, expected the copied range and 2 parts"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
