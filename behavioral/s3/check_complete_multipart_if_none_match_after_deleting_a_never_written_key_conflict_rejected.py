"""complete-multipart-if-none-match-after-deleting-a-never-written-key-conflict-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'complete-multipart-if-none-match-after-deleting-a-never-written-key-conflict-rejected'
GROUP = 'conditional-writes'
SERVICES = ['s3']

CONFLICT = (
    "The conditional request cannot succeed due to a conflicting operation against this resource."
)


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket):
    """Abort the bucket's open uploads and delete its objects, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            _teardown(lambda u=up: s3.abort_multipart_upload(
                Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"]), "NoSuchUpload")()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn):
    """The ``(code, message, HTTP status)`` ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _begin(ctx, s3, bucket, key, data):
    """Start an upload of ``key`` holding one part of ``data``."""
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(lambda u=upload_id: s3.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=u), "NoSuchUpload"))
    assert isinstance(upload_id, str) and upload_id, f"CreateMultipartUpload id {upload_id!r}"
    part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=data)
    return upload_id, {"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]}


def _keys(s3, bucket):
    found = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        found.update(obj["Key"] for obj in page.get("Contents", []))
    return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteObject on a key no object ever had, sent while an upload of that key is open, still
    makes its If-None-Match completion fail 409 ConditionalRequestConflict and write nothing;
    an identical upload with no delete in between completes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-absent-del-").lower()
    location = {}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # Twin with no delete: the condition holds on a key that does not exist.
    twin = "intake/twin.csv"
    twin_id, twin_parts = _begin(ctx, s3, bucket, twin, b"twin,rows\n1,2\n")
    twin_done = s3.complete_multipart_upload(Bucket=bucket, Key=twin, UploadId=twin_id,
                                             MultipartUpload=twin_parts, IfNoneMatch="*")
    assert twin_done["ResponseMetadata"]["HTTPStatusCode"] == 200, f"twin completion {twin_done!r}"

    key = "intake/target.csv"
    upload_id, parts = _begin(ctx, s3, bucket, key, b"target,rows\n3,4\n")
    deleted = s3.delete_object(Bucket=bucket, Key=key)
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeleteObject on the never-written key answered {deleted['ResponseMetadata']!r}"
    )

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=parts, IfNoneMatch="*"))
    assert got == ("ConditionalRequestConflict", CONFLICT, 409), (
        f"the completion after deleting a never-written key answered {got!r}"
    )

    present = _keys(s3, bucket)
    assert present == {twin}, f"the bucket lists {sorted(present)!r}, expected only the twin"
    twin_body = s3.get_object(Bucket=bucket, Key=twin)["Body"].read()
    assert twin_body == b"twin,rows\n1,2\n", f"the twin object holds {twin_body!r}"
    open_ids = {
        up["UploadId"]
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key)
        for up in page.get("Uploads", [])
    }
    assert upload_id in open_ids, (
        f"the refused upload is no longer listed as open; open uploads: {len(open_ids)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
