"""upload-id-open-when-its-bucket-was-deleted-rejected-in-the-recreated-bucket."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-id-open-when-its-bucket-was-deleted-rejected-in-the-recreated-bucket"
GROUP = "bucket-lifecycle"
SERVICES = ["s3"]

_KEY = "archive/blob.bin"
_PART = b"m" * (5 * 1024 * 1024)  # the minimum size of a non-final part


def _open_bucket(ctx, s3, name):
    """CreateBucket for ``name`` in the run Region and tag it."""
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "upload-after-reuse"}]}
    )


def _abort_open_uploads(s3, name):
    """Abort every in-progress multipart upload in ``name``; a gone bucket or upload is done."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=name):
            for up in page.get("Uploads", []):
                try:
                    s3.abort_multipart_upload(Bucket=name, Key=up["Key"], UploadId=up["UploadId"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NoSuchUpload":
                        raise
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_bucket(s3, name):
    """Abort uploads, delete objects, then delete ``name``; an absent bucket is already gone."""
    _abort_open_uploads(s3, name)
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refused(fn):
    """``(code, message)`` of the refusal; a call that succeeds raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call succeeded with {out!r}")


def _until_404(ctx, s3, name):
    """Poll HeadBucket until the deleted bucket answers 404."""
    deadline = time.monotonic() + max(15.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        try:
            s3.head_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "404":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted bucket still answered HeadBucket")
        time.sleep(2)


def _reopen(ctx, s3, name):
    """Re-create a just-deleted bucket name, backing off on OperationAborted."""
    deadline = time.monotonic() + max(20.0, min(240.0, ctx.time_left() - 60.0))
    pause = 2.0
    for _ in range(10):
        try:
            _open_bucket(ctx, s3, name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OperationAborted":
                raise
            if time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("re-creating the bucket answered OperationAborted throughout")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteBucket discards a multipart upload still in progress: once the name is re-created, a
    part sent under the old upload id is refused NoSuchUpload while a new upload completes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-mpureuse-")

    _open_bucket(ctx, s3, name)
    ctx.on_cleanup(lambda: _remove_bucket(s3, name))
    old_id = s3.create_multipart_upload(Bucket=name, Key=_KEY)["UploadId"]
    ctx.on_cleanup(lambda: _abort_open_uploads(s3, name))
    s3.upload_part(Bucket=name, Key=_KEY, UploadId=old_id, PartNumber=1, Body=_PART)
    parts = s3.list_parts(Bucket=name, Key=_KEY, UploadId=old_id).get("Parts", [])
    assert [p["PartNumber"] for p in parts] == [1], f"the open upload lists parts {parts!r}"

    s3.delete_bucket(Bucket=name)
    _until_404(ctx, s3, name)
    _reopen(ctx, s3, name)

    pending = s3.list_multipart_uploads(Bucket=name).get("Uploads", [])
    assert pending == [], f"the re-created bucket lists {len(pending)} in-progress upload(s)"

    got = _refused(
        lambda: s3.upload_part(Bucket=name, Key=_KEY, UploadId=old_id, PartNumber=2, Body=b"tail")
    )
    assert got == (
        "NoSuchUpload",
        "The specified upload does not exist. The upload ID may be invalid, "
        "or the upload may have been aborted or completed.",
    ), f"UploadPart under the discarded upload id gave {got!r}"

    new_id = s3.create_multipart_upload(Bucket=name, Key=_KEY)["UploadId"]
    etag = s3.upload_part(Bucket=name, Key=_KEY, UploadId=new_id, PartNumber=1, Body=b"tail")["ETag"]
    s3.complete_multipart_upload(
        Bucket=name, Key=_KEY, UploadId=new_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]},
    )
    body = s3.get_object(Bucket=name, Key=_KEY)["Body"].read()
    assert body == b"tail", f"the new upload's object holds {len(body)} bytes, expected 4"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
