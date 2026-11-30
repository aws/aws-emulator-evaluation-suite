"""complete-multipart-empty-parts-list-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-empty-parts-list-rejected"
GROUP = "multipart-manifest"
SERVICES = ["s3"]

_MALFORMED = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _teardown(undo, *not_found: str):
    """Cleanup that tolerates only the listed not-found codes and raises on anything else."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejected(fn) -> tuple:
    """The ``(code, message, status)`` S3 refused ``fn`` with; an accepted call raises."""
    try:
        out = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code"), e.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"S3 accepted a call it should refuse; response {out!r}")


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for u in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=o["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A CompleteMultipartUpload body whose part list holds no Part element is refused MalformedXML,
    leaves the key absent and the uploaded part intact; listing that part completes the object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-empty-")
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "media/clip.raw"
    chunk = bytes(range(256)) * 16
    uid = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=uid), "NoSuchUpload"))
    tag = s3.upload_part(Bucket=bucket, Key=key, UploadId=uid, PartNumber=1, Body=chunk)["ETag"]
    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=uid).get("Parts") or []
    assert [p["ETag"] for p in parts] == [tag], f"ListParts must show the one uploaded part; got {parts!r}"

    answer = _rejected(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=uid, MultipartUpload={"Parts": []}))
    assert answer == ("MalformedXML", _MALFORMED, 400), (
        f"an empty part list must be refused MalformedXML/400; got {answer!r}"
    )

    missing = _rejected(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert missing[:2] == ("NoSuchKey", "The specified key does not exist.") and missing[2] == 404, (
        f"the key must not exist after the refusal; GetObject gave {missing!r}"
    )
    kept = s3.list_parts(Bucket=bucket, Key=key, UploadId=uid).get("Parts") or []
    assert [(p["PartNumber"], p["ETag"], p["Size"]) for p in kept] == [(1, tag, len(chunk))], (
        f"the uploaded part must survive the refusal; ListParts gave {kept!r}"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=uid, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": tag}]})
    stored = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert stored == chunk, f"the completed object must be the part's bytes; got {len(stored)} bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
