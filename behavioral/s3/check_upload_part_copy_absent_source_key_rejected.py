"""upload-part-copy-absent-source-key-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-absent-source-key-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

PRESENT = "source/present.csv"
ABSENT = "source/never-uploaded.csv"
BODY = b"id,amount\n1,10\n"
DEST_KEY = "destination/assembled.csv"

_NO_SUCH_KEY_MSG = "The specified key does not exist."


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An UploadPartCopy whose CopySource key does not exist is rejected with NoSuchKey, the
    multipart upload it targets survives the rejection with no part recorded, and copying the
    same part number from a key that DOES exist then completes the upload normally.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    s3.put_object(Bucket=bucket, Key=PRESENT, Body=BODY)

    create = s3.create_multipart_upload(Bucket=bucket, Key=DEST_KEY)
    upload_id = create["UploadId"]
    ctx.on_cleanup(lambda: _abort_quietly(s3, bucket, DEST_KEY, upload_id))

    # Break exactly ONE thing: the source key for the part copy.
    code, message = _error(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=DEST_KEY, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": ABSENT}))
    assert (code, message) == ("NoSuchKey", _NO_SUCH_KEY_MSG), (
        f"UploadPartCopy from a key that does not exist returned {(code, message)!r}; real AWS "
        f"returns {('NoSuchKey', _NO_SUCH_KEY_MSG)!r}"
    )

    # The upload survives the rejection: it is still listed and in progress, not aborted.
    in_progress = {u["UploadId"] for u in s3.list_multipart_uploads(Bucket=bucket).get("Uploads", [])}
    assert upload_id in in_progress, (
        f"a rejected UploadPartCopy tore down the multipart upload {upload_id!r}; it is no longer "
        f"listed among {sorted(in_progress)!r}"
    )

    # The part itself is absent: no part was recorded for the failed part number.
    parts = s3.list_parts(Bucket=bucket, Key=DEST_KEY, UploadId=upload_id).get("Parts") or []
    assert parts == [], (
        f"a rejected UploadPartCopy recorded a part anyway: {parts!r}"
    )

    # Positive control IN THIS FILE: the SAME part number and upload, only the source key fixed,
    # copies and completes. Without this, an upload that rejects every part copy would also pass
    # above.
    part = s3.upload_part_copy(
        Bucket=bucket, Key=DEST_KEY, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": PRESENT})
    etag = part["CopyPartResult"]["ETag"]
    assert etag, "UploadPartCopy against the present key returned no ETag"
    s3.complete_multipart_upload(
        Bucket=bucket, Key=DEST_KEY, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})
    got = s3.get_object(Bucket=bucket, Key=DEST_KEY)["Body"].read()
    assert got == BODY, (
        f"the assembled object's body is {got!r}, expected {BODY!r}"
    )


def _error(fn):
    """The (code, message) of the ClientError fn() raises. Raises if it unexpectedly SUCCEEDS.

    Returning a falsy sentinel on success would turn the strongest possible signal — an emulator
    accepting input real AWS rejects — into something that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(
        "the call under test succeeded; real AWS rejects it, so accepting it is the finding"
    )


def _abort_quietly(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey", "NoSuchUpload"):
            raise


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-cp-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _drop_bucket() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            stale = ([{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions") or []]
                     + [{"Key": m["Key"], "VersionId": m["VersionId"]}
                        for m in page.get("DeleteMarkers") or []])
            if stale:
                s3.delete_objects(Bucket=name, Delete={"Objects": stale})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_drop_bucket)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
