"""complete-multipart-upload-if-none-match-after-a-delete-conflicts."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-if-none-match-after-a-delete-conflicts"
GROUP = "conditional-writes"
SERVICES = ["s3"]

_CONFLICT = (
    409,
    "ConditionalRequestConflict",
    "The conditional request cannot succeed due to a conflicting operation against this resource.",
)


def _gone_ok(fn, *codes: str):
    """Cleanup that runs ``fn()``; a refusal other than ``codes`` propagates."""

    def _call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _call


def _error(fn) -> tuple[int, str, str]:
    """``(status, Code, Message)`` of the refusal ``fn`` meets; a success raises naming its result."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code", ""),
                err.get("Message", ""))
    raise AssertionError(f"expected the request to be refused, it returned {out!r}")


def _http_status(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _one_part_upload(ctx, s3, bucket: str, key: str, data: bytes) -> tuple[str, list]:
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_gone_ok(
        lambda u=upload: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=u),
        "NoSuchUpload"))
    assert isinstance(upload, str) and 0 < len(upload) <= 1024, (
        f"initiating the upload of {key!r} returned an upload id of {len(str(upload))} chars"
    )
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload, PartNumber=1,
                          Body=data)["ETag"]
    return upload, [{"PartNumber": 1, "ETag": etag}]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A delete of the key while a multipart upload is open makes its If-None-Match completion
    conflict with 409 and write nothing, while a conditional PutObject retried after it succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cmpu").lower().replace("_", "-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    quiet, contested = "reports/quiet.bin", "reports/contested.bin"
    for k in (quiet, contested):
        ctx.on_cleanup(_gone_ok(lambda k=k: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))

    # Control: with nothing deleted under it, the conditional completion of an absent key writes it.
    upload, parts = _one_part_upload(ctx, s3, bucket, quiet, b"quiet part")
    s3.complete_multipart_upload(Bucket=bucket, Key=quiet, UploadId=upload, IfNoneMatch="*",
                                 MultipartUpload={"Parts": parts})
    body = s3.get_object(Bucket=bucket, Key=quiet)["Body"].read()
    assert body == b"quiet part", f"the conditional completion stored {body!r}"

    s3.put_object(Bucket=bucket, Key=contested, Body=b"original")
    upload, parts = _one_part_upload(ctx, s3, bucket, contested, b"multipart part")
    s3.delete_object(Bucket=bucket, Key=contested)
    status = _http_status(s3, bucket, contested)
    assert status == 404, f"after its delete the key answered HeadObject with {status!r}, not 404"

    got = _error(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=contested, UploadId=upload, IfNoneMatch="*",
        MultipartUpload={"Parts": parts}))
    assert got == _CONFLICT, f"completing after the delete gave {got!r}, expected {_CONFLICT!r}"
    status = _http_status(s3, bucket, contested)
    assert status == 404, f"the conflicted completion left HeadObject answering {status!r}, not 404"

    s3.put_object(Bucket=bucket, Key=contested, Body=b"retried", IfNoneMatch="*")
    stored = s3.get_object(Bucket=bucket, Key=contested)["Body"].read()
    assert stored == b"retried", f"the retried conditional PutObject stored {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
