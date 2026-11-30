"""complete-multipart-with-a-subset-of-parts-assembles-only-the-listed-ones."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-with-a-subset-of-parts-assembles-only-the-listed-ones"
GROUP = "multipart-manifest"
SERVICES = ["s3"]

_MIB = 1024 * 1024
_UPLOAD_ABSENT = (
    "The specified upload does not exist. The upload ID may be invalid, "
    "or the upload may have been aborted or completed."
)


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: the named not-found codes mean gone, every other error propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    try:
        value = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code"), e.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the request was expected to fail but returned {value!r}")


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for u in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=o["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Completing an upload with only parts 1 and 3 of three uploaded builds the object from those two
    alone: its bytes and its two-part ETag exclude part 2, and the upload with its parts is gone.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-subset-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "assembled/report.dat"
    # Part 1 is not last in the completed object, so it must meet the 5 MiB part minimum.
    bodies = {1: b"A" * (5 * _MIB), 2: b"B" * 4096, 3: b"C" * 3000}
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id), "NoSuchUpload"))
    etags = {
        n: s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=n, Body=b)["ETag"]
        for n, b in bodies.items()
    }
    listed = sorted(p["PartNumber"] for p in s3.list_parts(
        Bucket=bucket, Key=key, UploadId=upload_id).get("Parts") or [])
    assert listed == [1, 2, 3], f"all three uploaded parts must be listed before completion; got {listed!r}"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": n, "ETag": etags[n]} for n in (1, 3)]})

    want = bodies[1] + bodies[3]
    composite = hashlib.md5(b"".join(hashlib.md5(bodies[n]).digest() for n in (1, 3))).hexdigest()
    expected_etag = f'"{composite}-2"'
    assert done["ETag"] == expected_etag, (
        f"the completed ETag must be the MD5 of parts 1 and 3's MD5s with a -2 suffix, "
        f"{expected_etag!r}; got {done['ETag']!r}"
    )
    obj = s3.get_object(Bucket=bucket, Key=key)
    data = obj["Body"].read()
    assert obj["ContentLength"] == len(want), (
        f"the object must be {len(want)} bytes (parts 1 and 3); ContentLength {obj['ContentLength']!r}"
    )
    assert data == want, f"the object must be part 1 followed by part 3; read {len(data)} bytes"
    assert b"B" not in data, "bytes of the unlisted part 2 must not appear in the object"
    assert obj["ETag"] == expected_etag, f"GetObject must report the completed ETag; got {obj['ETag']!r}"

    gone = _refused(lambda: s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id))
    assert gone == ("NoSuchUpload", _UPLOAD_ABSENT, 404), (
        f"after completion the upload and its unlisted part must be gone (NoSuchUpload/404); got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
