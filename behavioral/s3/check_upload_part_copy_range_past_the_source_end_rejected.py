"""upload-part-copy-range-past-the-source-end-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-range-past-the-source-end-rejected"
GROUP = "object-integrity"
SERVICES = ["s3"]

# A range copy needs a source larger than 5 MB.
_SOURCE = bytes(range(256)) * (5 * 1024 * 4) + b"tail-sixteen-byt"
_SRC_KEY = "archive/source.bin"
_DST_KEY = "archive/copy.bin"


def _refusal(fn) -> tuple:
    """(Code, Message) of the error ``fn`` raises; an accepted request raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain_and_delete(s3, bucket: str) -> None:
    """Remove every object version, delete marker and open upload, then the bucket itself."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
            if out.get("Errors"):
                raise AssertionError(f"could not delete {out['Errors']!r} from the bucket")
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPartCopy refuses a CopySourceRange ending one byte past the source and records no
    part, while the range ending on the source's last byte copies it whole into the new object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-cprange-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    size = len(_SOURCE)
    s3.put_object(Bucket=bucket, Key=_SRC_KEY, Body=_SOURCE)
    source = {"Bucket": bucket, "Key": _SRC_KEY}

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_DST_KEY)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda u=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=_DST_KEY, UploadId=u),
        "NoSuchUpload", "NoSuchBucket"))

    past_end = f"bytes=0-{size}"
    got = _refusal(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=_DST_KEY, UploadId=upload_id, PartNumber=1,
        CopySource=source, CopySourceRange=past_end))
    want = ("InvalidArgument", f"Range specified is not valid for source object of size: {size}")
    assert got == want, f"UploadPartCopy with {past_end} of a {size}-byte source answered {got!r}"

    pending = s3.list_parts(Bucket=bucket, Key=_DST_KEY, UploadId=upload_id)
    assert not pending.get("Parts"), (
        f"the refused range copy was recorded as a part: {pending.get('Parts')!r}")

    whole = f"bytes=0-{size - 1}"
    copied = s3.upload_part_copy(
        Bucket=bucket, Key=_DST_KEY, UploadId=upload_id, PartNumber=1,
        CopySource=source, CopySourceRange=whole)["CopyPartResult"]
    digest = hashlib.md5(_SOURCE).digest()
    assert copied["ETag"] == f'"{digest.hex()}"', (
        f"copying {whole} answered part ETag {copied['ETag']!r}, expected the source MD5 {digest.hex()!r}")

    listed = s3.list_parts(Bucket=bucket, Key=_DST_KEY, UploadId=upload_id)
    seen = [(p["PartNumber"], p["Size"]) for p in listed.get("Parts", [])]
    assert seen == [(1, size)], f"ListParts shows {seen!r}; expected only part 1 of {size} bytes"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_DST_KEY, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["ETag"]}]})
    composite = hashlib.md5(digest).hexdigest()
    assert done["ETag"] == f'"{composite}-1"', (
        f"the completed copy's ETag is {done['ETag']!r}, expected the one-part form {composite!r}-1")

    served = s3.get_object(Bucket=bucket, Key=_DST_KEY)
    body = served["Body"].read()
    assert body == _SOURCE, (
        f"the assembled object holds {len(body)} bytes that differ from the {size}-byte source")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
