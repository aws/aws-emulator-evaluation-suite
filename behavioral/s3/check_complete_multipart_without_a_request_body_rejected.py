"""complete-multipart-without-a-request-body-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-without-a-request-body-rejected"
GROUP = "multipart-manifest"
SERVICES = ["s3"]

_NEEDS_A_PART = "You must specify at least one part"


def _teardown(undo, *not_found: str):
    """Run ``undo``; swallow only ``not_found`` codes so a failed delete surfaces."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _failure(fn) -> tuple:
    """``(code, message, status)`` of the refusal ``fn`` meets; raises when it is accepted."""
    try:
        reply = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"S3 accepted the request; reply {reply!r}")


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=o["Key"])
    s3.delete_bucket(Bucket=bucket)


def _uploads_for(s3, bucket: str, key: str) -> list:
    pages = s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key)
    return [u["UploadId"] for p in pages for u in p.get("Uploads") or [] if u["Key"] == key]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CompleteMultipartUpload sent with no part list at all is refused InvalidRequest ("You must
    specify at least one part"): the upload stays open with its part, and a request listing it completes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-nobody-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "backups/node-a.tar"
    blob = b"\x00\x01archive-block\x02\x03" * 100
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id), "NoSuchUpload"))
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=blob)["ETag"]
    assert _uploads_for(s3, bucket, key) == [upload_id], (
        f"the started upload must be listed as the key's only open upload; got {_uploads_for(s3, bucket, key)!r}"
    )

    result = _failure(lambda: s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id))
    assert result == ("InvalidRequest", _NEEDS_A_PART, 400), (
        f"a completion with no part list must be refused InvalidRequest/400 {_NEEDS_A_PART!r}; got {result!r}"
    )

    head = _failure(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert (head[0], head[2]) == ("404", 404), f"the key must stay absent after the refusal; HeadObject gave {head!r}"
    assert _uploads_for(s3, bucket, key) == [upload_id], "the refused completion must leave the upload open"
    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts") or []
    assert [(p["PartNumber"], p["ETag"]) for p in parts] == [(1, etag)], (
        f"part 1 must still be held by the upload; ListParts gave {parts!r}"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})
    got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert got == blob, f"the completed object must hold the part's bytes; got {len(got)} bytes"
    assert _uploads_for(s3, bucket, key) == [], "a completed upload must no longer be listed as open"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
