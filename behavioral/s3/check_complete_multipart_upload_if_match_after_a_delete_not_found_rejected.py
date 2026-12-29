"""complete-multipart-upload-if-match-after-a-delete-not-found-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-if-match-after-a-delete-not-found-rejected"
GROUP = "conditional-writes"
SERVICES = ["s3"]


def _cleanup_call(fn, *absent: str):
    """Run ``fn()`` as a teardown; any error but the named absent codes is raised."""

    def _do() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _do


def _rejection(fn) -> tuple[str, str]:
    """The refusal ``fn`` meets as ``(code, message)``; an accepted call raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused but returned {reply!r}")


def _versions_under(s3, bucket: str, key: str) -> list:
    """Every version and delete marker stored under exactly ``key``."""
    found = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            if v["Key"] == key:
                found.append(v["VersionId"])
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An If-Match completion of a multipart upload whose key was deleted after the upload began
    is refused as not found and stores nothing; with the key intact the same completion replaces it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ifm").lower().replace("_", "-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_cleanup_call(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    keys = {"kept": "batch/kept.dat", "deleted": "batch/deleted.dat"}
    for k in keys.values():
        ctx.on_cleanup(_cleanup_call(lambda k=k: s3.delete_object(Bucket=bucket, Key=k),
                                     "NoSuchKey"))
    etags, uploads = {}, {}
    for role, key in keys.items():
        etags[role] = s3.put_object(Bucket=bucket, Key=key, Body=f"{role} v1".encode())["ETag"]
        upload = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
        ctx.on_cleanup(_cleanup_call(
            lambda k=key, u=upload: s3.abort_multipart_upload(Bucket=bucket, Key=k, UploadId=u),
            "NoSuchUpload"))
        assert isinstance(upload, str) and 0 < len(upload) <= 1024, (
            f"initiating the upload of {key!r} returned an upload id of {len(str(upload))} chars"
        )
        part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload, PartNumber=1,
                              Body=f"{role} v2".encode())
        uploads[role] = (upload, [{"PartNumber": 1, "ETag": part["ETag"]}])

    upload, parts = uploads["kept"]
    s3.complete_multipart_upload(Bucket=bucket, Key=keys["kept"], UploadId=upload,
                                 IfMatch=etags["kept"], MultipartUpload={"Parts": parts})
    body = s3.get_object(Bucket=bucket, Key=keys["kept"])["Body"].read()
    assert body == b"kept v2", f"the If-Match completion of an intact key stored {body!r}"

    s3.delete_object(Bucket=bucket, Key=keys["deleted"])
    upload, parts = uploads["deleted"]
    got = _rejection(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=keys["deleted"], UploadId=upload, IfMatch=etags["deleted"],
        MultipartUpload={"Parts": parts}))
    expected = ("NoSuchKey", "The specified key does not exist.")
    assert got == expected, f"completing after the delete gave {got!r}, expected {expected!r}"
    left = _versions_under(s3, bucket, keys["deleted"])
    assert left == [], f"the refused completion left {len(left)} version(s) under its key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
