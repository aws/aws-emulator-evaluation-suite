"""get-part-refuses-an-upload-completed-with-non-consecutive-part-numbers."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-refuses-an-upload-completed-with-non-consecutive-part-numbers"
GROUP = "multipart"
SERVICES = ["s3"]

_LEAD = b"leading part, padded to the multipart minimum " * 114000  # just over 5 MiB
_GAPPED_TAIL = b"closing bytes stored under part number three"
_DENSE_TAIL = b"closing bytes stored under part number two"
_GAPPED_REFUSAL = (
    "UnsupportedOperation",
    "GetPart is not supported for this object because its multipart upload was completed with "
    "non-consecutive part numbers. Use GetObject instead.",
    405,
)


def _refusal(fn):
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"GetPart served a part it should refuse: {answer!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object and open upload, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _assemble(s3, bucket: str, key: str, parts: list) -> str:
    """Upload ``parts`` as (number, bytes) under one upload, complete it, return its upload id."""
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    listed = []
    for number, data in parts:
        etag = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=data
        )["ETag"]
        listed.append({"PartNumber": number, "ETag": etag})
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": listed}
    )
    return upload_id


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPart refuses every part of an upload completed with part numbers 1 and 3, while the object
    still reads whole and by its renumbered parts, and an upload completed as 1 and 2 serves its parts.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpgap-").lower()[:63]
    create = {"Bucket": bucket}
    # CreateBucket takes no LocationConstraint in us-east-1 only.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))

    gapped = _assemble(s3, bucket, "gapped.bin", [(1, _LEAD), (3, _GAPPED_TAIL)])
    dense = _assemble(s3, bucket, "dense.bin", [(1, _LEAD), (2, _DENSE_TAIL)])

    served = s3.get_part(Bucket=bucket, Key="dense.bin", UploadId=dense, PartNumber=2)["Body"].read()
    assert served == _DENSE_TAIL, f"part 2 of the consecutive upload read back {served[:60]!r}"

    for number in (1, 3):
        got = _refusal(
            lambda n=number: s3.get_part(Bucket=bucket, Key="gapped.bin", UploadId=gapped, PartNumber=n)
        )
        assert got == _GAPPED_REFUSAL, f"GetPart of part {number} of the gapped upload answered {got!r}"

    whole = s3.get_object(Bucket=bucket, Key="gapped.bin")["Body"].read()
    want = hashlib.sha256(_LEAD + _GAPPED_TAIL).hexdigest()
    assert hashlib.sha256(whole).hexdigest() == want, (
        f"the gapped object read back {len(whole)} bytes that differ from the two parts uploaded"
    )
    second = s3.get_object(Bucket=bucket, Key="gapped.bin", PartNumber=2)
    tail = second["Body"].read()
    assert (tail, second.get("PartsCount")) == (_GAPPED_TAIL, 2), (
        f"GetObject part 2 of the gapped object gave {tail[:60]!r} with PartsCount "
        f"{second.get('PartsCount')!r}, expected the part uploaded as 3 and a count of 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
