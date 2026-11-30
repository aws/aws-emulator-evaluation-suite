"""complete-multipart-with-an-empty-part-list-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-with-an-empty-part-list-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

_PAYLOAD = b"a single short part that is also the last one\n" * 9


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Completing an upload whose request names no parts is refused, creates no object and
    keeps the uploaded part; naming that part then completes the object with its bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-emptyparts-")
    key = "empty-list/object.txt"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload", "NoSuchBucket"))
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id,
                          PartNumber=1, Body=_PAYLOAD)["ETag"]

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": []}))
    want = ("MalformedXML", "The XML you provided was not well-formed or did not validate "
            "against our published schema")
    assert got == want, f"a completion naming no parts gave {got!r}, expected {want!r}"

    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert missing == ("404", "Not Found"), (
        f"HeadObject after the refused completion gave {missing!r}, expected ('404', 'Not Found')")
    held = [(p["PartNumber"], p["Size"])
            for p in s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])]
    assert held == [(1, len(_PAYLOAD))], (
        f"the refused completion must leave part 1 in the open upload; ListParts shows {held!r}")

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _PAYLOAD, f"the completed object holds {len(body)} bytes, not the uploaded part"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
