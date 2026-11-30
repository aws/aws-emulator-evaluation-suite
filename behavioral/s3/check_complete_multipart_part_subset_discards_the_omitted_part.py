"""complete-multipart-part-subset-discards-the-omitted-part."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-part-subset-discards-the-omitted-part"
GROUP = "multipart"
SERVICES = ["s3"]

_MIB = 1024 * 1024
_FIRST = b"F" * (5 * _MIB)
_OMITTED = b"O" * (5 * _MIB)
_LAST = b"L" * 4096


def _location(ctx, bucket: str) -> dict:
    kwargs = {"Bucket": bucket}
    if ctx.region and ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return kwargs


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object and pending upload, then the bucket; only NoSuchBucket means gone."""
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Completing an upload with parts 1 and 3 of three uploaded builds the object from those two
    alone: part 2's bytes are in no part of the object and the upload's parts are gone."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-subset-")
    key = "assembled/object.bin"

    s3.create_bucket(**_location(ctx, bucket))
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    etags = {}
    for number, body in ((1, _FIRST), (2, _OMITTED), (3, _LAST)):
        etags[number] = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=body
        )["ETag"]

    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    assert [(p["PartNumber"], p["Size"]) for p in listed] == [
        (1, len(_FIRST)), (2, len(_OMITTED)), (3, len(_LAST))
    ], f"before completion ListParts showed {[(p['PartNumber'], p['Size']) for p in listed]!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": etags[1]},
            {"PartNumber": 3, "ETag": etags[3]},
        ]},
    )

    whole = s3.get_object(Bucket=bucket, Key=key)
    data = whole["Body"].read()
    expected = _FIRST + _LAST
    assert len(data) == len(expected), f"object is {len(data)} bytes, expected {len(expected)}"
    assert hashlib.sha256(data).hexdigest() == hashlib.sha256(expected).hexdigest(), (
        f"object bytes differ from parts 1+3; omitted-part bytes present: {_OMITTED[:16] in data!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=key, PartNumber=1)
    assert head.get("PartsCount") == 2, f"object reports PartsCount {head.get('PartsCount')!r}, expected 2"
    assert head["ETag"].endswith('-2"'), f"multipart ETag {head['ETag']!r} does not name 2 parts"

    second = s3.get_object(Bucket=bucket, Key=key, PartNumber=2)
    second_bytes = second["Body"].read()
    assert second_bytes == _LAST, (
        f"part 2 of the object is {len(second_bytes)} bytes starting {second_bytes[:8]!r}, "
        f"expected the {len(_LAST)} bytes uploaded as part 3"
    )

    code, message = _refusal(lambda: s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id))
    assert (code, message) == (
        "NoSuchUpload",
        "The specified upload does not exist. The upload ID may be invalid, "
        "or the upload may have been aborted or completed.",
    ), f"ListParts after completion answered {(code, message)!r}"

    pending = [
        u["UploadId"]
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket)
        for u in page.get("Uploads", [])
    ]
    assert upload_id not in pending, f"completed upload still listed among {len(pending)} upload(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
