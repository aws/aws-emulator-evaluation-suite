"""complete-multipart-empty-part-number-element-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-empty-part-number-element-rejected"
GROUP = "multipart-upload"
SERVICES = ["s3"]

_KEY = "assembled/one-part.bin"
_PAYLOAD = b"part-one-of-one:" + bytes(range(256)) * 8
_FILLED = b"<PartNumber>1</PartNumber>"
_BLANKED = b"<PartNumber></PartNumber>"
_REFUSAL = ("InvalidArgument", "PartNumber must be >= 1")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` S3 refuses ``fn`` with; raises when S3 accepts it."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"S3 accepted the request instead of refusing it: {out!r}")


def _complete_with_blank_part_number(s3, bucket: str, upload_id: str, parts: list):
    """CompleteMultipartUpload whose one Part carries an empty PartNumber element.

    The SDK serialises PartNumber only as an integer, so the element is blanked before signing;
    a body checksum header the SDK sent is recomputed over the edited body.
    """

    def blank(request, **_):
        body = request.data if isinstance(request.data, bytes) else request.data.encode()
        assert body.count(_FILLED) == 1, f"the serialised body has no single {_FILLED!r}"
        body = body.replace(_FILLED, _BLANKED)
        for header in list(request.headers.keys()):
            if header.lower() == "content-md5":
                request.headers[header] = base64.b64encode(hashlib.md5(body).digest()).decode()
        request.headers["Content-Length"] = str(len(body))
        request.data = body

    event = "before-sign.s3.CompleteMultipartUpload"
    s3.meta.events.register(event, blank)
    try:
        return s3.complete_multipart_upload(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload={"Parts": parts})
    finally:
        s3.meta.events.unregister(event, blank)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """CompleteMultipartUpload refuses a part list whose PartNumber element is empty: no object is
    created and the upload keeps its part, which the same list with PartNumber 1 then assembles.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cmpn-").lower()
    created = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        created["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**created)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id),
        "NoSuchUpload"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchKey"))
    etag = s3.upload_part(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=_PAYLOAD)["ETag"]
    parts = [{"PartNumber": 1, "ETag": etag}]

    got = _rejection(lambda: _complete_with_blank_part_number(s3, bucket, upload_id, parts))
    assert got == _REFUSAL, f"completing with an empty PartNumber element answered {got!r}"

    missing = _rejection(lambda: s3.head_object(Bucket=bucket, Key=_KEY))
    assert missing == ("404", "Not Found"), f"after the refused completion HeadObject answered {missing!r}"
    listed = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)["Parts"]
    assert [(p["PartNumber"], p["ETag"], p["Size"]) for p in listed] == [
        (1, etag, len(_PAYLOAD))
    ], f"after the refused completion the upload lists parts {listed!r}"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload={"Parts": parts})
    assert done["ETag"].strip('"').endswith("-1"), (
        f"the one-part completion returned ETag {done['ETag']!r}, expected a '-1' part count"
    )
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert body == _PAYLOAD, f"the assembled object holds {len(body)} bytes, not the part sent"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
