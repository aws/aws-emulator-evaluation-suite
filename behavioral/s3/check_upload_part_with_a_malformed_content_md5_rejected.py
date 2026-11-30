"""upload-part-with-a-malformed-content-md5-rejected."""
from __future__ import annotations

import base64
import hashlib
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-with-a-malformed-content-md5-rejected"
GROUP = "object-integrity"
SERVICES = ["s3"]

_PART = b"sensor frame 7f: 21.5C 40%RH;" * 40
_KEY = "telemetry/frames.bin"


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
    """UploadPart refuses a Content-MD5 that is not a Base64 128-bit digest and records no part;
    the same part under its true digest is kept and completes into an object holding its bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-md5part-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=_KEY, ChecksumAlgorithm="CRC32")["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda u=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=u),
        "NoSuchUpload", "NoSuchBucket"))

    digest = hashlib.md5(_PART).digest()
    malformed = {
        "text outside the Base64 alphabet": "frame*digest*not*base64",
        "Base64 of only the first 8 digest bytes": base64.b64encode(digest[:8]).decode(),
    }
    for label, value in malformed.items():
        got = _refusal(lambda v=value: s3.upload_part(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=_PART,
            ChecksumAlgorithm="CRC32", ContentMD5=v))
        want = ("InvalidDigest", "The Content-MD5 you specified was invalid.")
        assert got == want, f"UploadPart with Content-MD5 as {label} answered {got!r}, expected {want!r}"

    before = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    assert not before.get("Parts"), (
        f"the refused part uploads were recorded: {before.get('Parts')!r}")

    part = s3.upload_part(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=_PART,
        ChecksumAlgorithm="CRC32", ContentMD5=base64.b64encode(digest).decode())
    assert part["ETag"] == f'"{digest.hex()}"', (
        f"UploadPart with the true digest answered ETag {part['ETag']!r}, "
        f"expected the part's MD5 {digest.hex()!r}")
    crc = base64.b64encode(zlib.crc32(_PART).to_bytes(4, "big")).decode()
    assert part["ChecksumCRC32"] == crc, (
        f"UploadPart reported CRC32 {part['ChecksumCRC32']!r}, the part's own CRC32 is {crc!r}")

    after = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    seen = [(p["PartNumber"], p["ETag"], p["Size"]) for p in after.get("Parts", [])]
    assert seen == [(1, part["ETag"], len(_PART))], (
        f"ListParts shows {seen!r}; expected only part 1 of {len(_PART)} bytes with its upload ETag")

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": part["ETag"], "ChecksumCRC32": part["ChecksumCRC32"]}]})
    composite = hashlib.md5(digest).hexdigest()
    assert done["ETag"] == f'"{composite}-1"', (
        f"the completed upload's ETag is {done['ETag']!r}, expected the one-part form {composite!r}-1")

    served = s3.get_object(Bucket=bucket, Key=_KEY)
    body = served["Body"].read()
    assert body == _PART, (
        f"GetObject served {len(body)} bytes that differ from the {len(_PART)}-byte part uploaded")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
