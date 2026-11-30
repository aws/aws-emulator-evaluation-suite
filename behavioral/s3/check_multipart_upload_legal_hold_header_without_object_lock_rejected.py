"""multipart-upload-legal-hold-header-without-object-lock-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-upload-legal-hold-header-without-object-lock-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_MISSING_LOCK = ("InvalidRequest", "Bucket is missing ObjectLockConfiguration")
_PART = b"x" * (5 * 1024 * 1024)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming the response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _new_bucket(ctx, s3, bucket: str, **extra) -> None:
    args = {"Bucket": bucket, **extra}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, lift each legal hold, delete every version, then the bucket."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for u in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []):
                if s3.head_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"]).get(
                        "ObjectLockLegalHoldStatus") == "ON":
                    s3.put_object_legal_hold(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                             LegalHold={"Status": "OFF"})
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            for m in page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _open_uploads(s3, bucket: str, key: str) -> list[str]:
    ids = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key):
        ids += [u["UploadId"] for u in page.get("Uploads", []) if u["Key"] == key]
    return ids


def _multipart(s3, bucket: str, key: str, **extra) -> dict:
    """Upload two parts under one upload and complete it; the CompleteMultipartUpload answer."""
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32", **extra)
    uid = upload["UploadId"]
    parts = []
    for number, data in ((1, _PART), (2, b"tail")):
        part = s3.upload_part(Bucket=bucket, Key=key, UploadId=uid, PartNumber=number, Body=data,
                              ChecksumAlgorithm="CRC32")
        parts.append({"PartNumber": number, "ETag": part["ETag"], "ChecksumCRC32": part["ChecksumCRC32"]})
    return s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=uid,
                                        MultipartUpload={"Parts": parts})


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreateMultipartUpload with a legal-hold header is refused on a bucket without Object Lock and
    opens no upload; without the header it completes there, and with it on an Object Lock bucket
    the completed object carries the hold."""
    s3 = ctx.client("s3")
    plain = ctx.unique_name("sim2real-mplh-")
    _new_bucket(ctx, s3, plain)
    ctx.on_cleanup(lambda: _drop_bucket(s3, plain))
    s3.put_bucket_versioning(Bucket=plain, VersioningConfiguration={"Status": "Enabled"})

    key = "archive/backup.tar"
    got = _refusal(lambda: s3.create_multipart_upload(Bucket=plain, Key=key,
                                                      ObjectLockLegalHoldStatus="ON"))
    assert got == _MISSING_LOCK, (
        f"CreateMultipartUpload with a legal-hold header gave {got!r}, expected {_MISSING_LOCK!r}"
    )
    opened = _open_uploads(s3, plain, key)
    assert opened == [], f"the refused CreateMultipartUpload left {len(opened)} upload(s) open"

    # Legal neighbour: the same upload without the header completes on the same bucket.
    done = _multipart(s3, plain, key)
    head = s3.head_object(Bucket=plain, Key=key, VersionId=done["VersionId"])
    assert head["ContentLength"] == len(_PART) + 4, f"the completed object is {head['ContentLength']} bytes"
    assert "ObjectLockLegalHoldStatus" not in head, (
        f"an object in a bucket without Object Lock reports hold {head.get('ObjectLockLegalHoldStatus')!r}"
    )

    # Twin: with Object Lock on the bucket, the header-carrying upload completes under the hold.
    locked = ctx.unique_name("sim2real-mplh-lk-")
    _new_bucket(ctx, s3, locked, ObjectLockEnabledForBucket=True)
    ctx.on_cleanup(lambda: _drop_bucket(s3, locked))
    held = _multipart(s3, locked, key, ObjectLockLegalHoldStatus="ON")
    hold = s3.get_object_legal_hold(Bucket=locked, Key=key, VersionId=held["VersionId"])["LegalHold"]
    assert hold == {"Status": "ON"}, f"GetObjectLegalHold on the completed held upload returned {hold!r}"
    size = s3.head_object(Bucket=locked, Key=key, VersionId=held["VersionId"])["ContentLength"]
    assert size == len(_PART) + 4, f"the held multipart object is {size} bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
