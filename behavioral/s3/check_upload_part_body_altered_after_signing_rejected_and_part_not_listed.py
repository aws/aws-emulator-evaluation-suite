"""upload-part-body-altered-after-signing-rejected-and-part-not-listed."""
from __future__ import annotations

import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-body-altered-after-signing-rejected-and-part-not-listed"
GROUP = "payload-integrity"
SERVICES = ["s3"]

_PART = b"segment-0001;sensor=north;reading=0042\n" * 16
_ON_WIRE = _PART.replace(b"reading=0042", b"reading=7042", 1)
_MISMATCH = "The provided 'x-amz-content-sha256' header does not match what was computed."


def _refused(fn):
    """(HTTP status, Error dict) of the refusal ``fn`` raises; success is an AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _part_numbers(s3, bucket, key, upload_id):
    pages = s3.get_paginator("list_parts").paginate(Bucket=bucket, Key=key, UploadId=upload_id)
    return [(p["PartNumber"], p["ETag"], p["Size"]) for page in pages for p in page.get("Parts", [])]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An UploadPart whose bytes differ from the signed x-amz-content-sha256 is refused with
    XAmzContentSHA256Mismatch and records no part; the unaltered part then completes the object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    """
    s3 = ctx.client(
        "s3",
        config=Config(
            request_checksum_calculation="when_required",
            s3={"payload_signing_enabled": True},
        ),
    )
    bucket = ctx.unique_name("sim2real-behav-s3mpsha-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    key = "telemetry/north.log"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(
        _teardown(
            lambda u=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=u),
            "NoSuchUpload",
        )
    )

    tamper = {"armed": False}

    def _rewrite(request, **_):
        if tamper["armed"]:
            request.body = _ON_WIRE

    s3.meta.events.register("before-send.s3.UploadPart", _rewrite)
    assert len(_ON_WIRE) == len(_PART) and _ON_WIRE != _PART, "the rewritten part must keep its size"

    tamper["armed"] = True
    status, err = _refused(
        lambda: s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=_PART)
    )
    tamper["armed"] = False
    got = (status, err.get("Code"), err.get("Message"))
    assert got == (400, "XAmzContentSHA256Mismatch", _MISMATCH), (
        f"a part whose bytes changed after signing was answered {got!r}"
    )
    received = err.get("S3ComputedContentSHA256")
    assert received == hashlib.sha256(_ON_WIRE).hexdigest(), (
        f"the refusal must name the SHA-256 of the bytes received, got {received!r}"
    )

    listed = _part_numbers(s3, bucket, key, upload_id)
    assert listed == [], f"a refused part must not be recorded; ListParts shows {listed!r}"

    etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=_PART
    )["ETag"]
    want = f'"{hashlib.md5(_PART).hexdigest()}"'
    listed = _part_numbers(s3, bucket, key, upload_id)
    assert listed == [(1, want, len(_PART))], (
        f"the unaltered part should list as (1, {want}, {len(_PART)}); ListParts shows {listed!r}"
    )
    s3.complete_multipart_upload(
        Bucket=bucket,
        Key=key,
        UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]},
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _PART, f"the completed object holds {body[:60]!r}, expected the signed part bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
