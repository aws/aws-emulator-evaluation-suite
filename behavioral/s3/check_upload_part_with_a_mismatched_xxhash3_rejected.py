"""upload-part-with-a-mismatched-xxhash3-rejected."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-with-a-mismatched-xxhash3-rejected"
GROUP = "multipart_checksums"
SERVICES = ["s3"]


def _xxh3_b64(data: bytes) -> str:
    return base64.b64encode(XXHash.compute_xxhash3_64(data)).decode("ascii")


def _make_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _empty_and_delete(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; a bucket already gone is fine."""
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


def _expect_refusal(fn, code: str, message: str, context: str) -> None:
    """Assert ``fn`` is refused with exactly ``code`` and ``message``; a success fails too."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        assert got == (code, message), f"{context} answered {got!r}, want {(code, message)!r}"
        return
    raise AssertionError(f"{context} was accepted, expected {code}: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPart whose ChecksumXXHASH3 is not the XXH3-64 of its bytes is refused with BadDigest
    and leaves the part slot empty; the same bytes with their true digest are stored and complete.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpxxbad-")
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "telemetry/batch-0042.ndjson"
    created = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="XXHASH3")
    upload_id = created["UploadId"]
    ctx.on_cleanup(lambda: _abort(s3, bucket, key, upload_id))

    body = b'{"sensor": "t-11", "reading": 21.5}\n' * 64
    wrong = _xxh3_b64(body + b"\n")
    _expect_refusal(
        lambda: s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=body,
            ChecksumXXHASH3=wrong,
        ),
        "BadDigest", "The XXHASH3 you specified did not match the calculated checksum.",
        "a part sent with another payload's XXHASH3",
    )

    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])
    assert listed == [], f"the refused part was stored anyway: ListParts shows {listed!r}"

    right = _xxh3_b64(body)
    stored = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=body,
        ChecksumXXHASH3=right,
    )
    assert stored.get("ChecksumXXHASH3") == right, (
        f"the part sent with its true digest returned ChecksumXXHASH3="
        f"{stored.get('ChecksumXXHASH3')!r}, want {right!r}"
    )
    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    assert [(p["PartNumber"], p.get("ChecksumXXHASH3"), p["Size"]) for p in parts] == [
        (1, right, len(body))
    ], f"ListParts after the accepted part shows {parts!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": stored["ETag"], "ChecksumXXHASH3": right}
        ]},
    )
    read = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert read == body, f"the completed object holds {len(read)} bytes, not the accepted part"


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    """Abort the upload; one already completed or aborted answers NoSuchUpload."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
