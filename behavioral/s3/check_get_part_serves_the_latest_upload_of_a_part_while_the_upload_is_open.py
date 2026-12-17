"""get-part-serves-the-latest-upload-of-a-part-while-the-upload-is-open."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-serves-the-latest-upload-of-a-part-while-the-upload-is-open"
GROUP = "get-part"
SERVICES = ["s3"]


def _gone_ok(action, *codes: str):
    """Wrap a delete so that only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _read_part(s3, bucket: str, key: str, upload_id: str, **extra) -> tuple[dict, bytes]:
    out = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, **extra)
    return out, out["Body"].read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPart on an open upload reports MultipartUploadStatus IN_PROGRESS and serves the part last
    uploaded under its number, with that upload's ETag, also as a 206 byte range; once completed it
    reports COMPLETED and serves the same bytes and ETag.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpopen-")
    key = "drafts/letter.txt"
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_gone_ok(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))

    early = b"Dear reader, a rough opening line."
    early_etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=early
    )["ETag"]
    got, body = _read_part(s3, bucket, key, upload_id)
    assert got.get("MultipartUploadStatus") == "IN_PROGRESS", (
        f"the open upload reported status {got.get('MultipartUploadStatus')!r}"
    )
    assert body == early, f"the open upload served {body!r}, expected {early!r}"
    assert got["ETag"] == early_etag, "the open upload's part ETag differs from UploadPart's"
    assert got.get("StorageClass") == "STANDARD", f"storage class {got.get('StorageClass')!r}"

    final = b"Dear reader, the settled opening, now longer than the first."
    final_etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=final
    )["ETag"]
    assert final_etag != early_etag, "re-uploading different bytes kept the same ETag"

    ranged, window = _read_part(s3, bucket, key, upload_id, Range="bytes=6-11")
    status = ranged["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 206, f"the ranged read of the open upload answered {status}"
    assert window == final[6:12], f"the range served {window!r}, expected {final[6:12]!r}"
    assert ranged.get("ContentRange") == f"bytes 6-11/{len(final)}", (
        f"ContentRange {ranged.get('ContentRange')!r}, expected bytes 6-11/{len(final)}"
    )
    assert ranged["ETag"] == final_etag, "the ranged read's ETag is not the latest upload's"
    assert ranged.get("MultipartUploadStatus") == "IN_PROGRESS", (
        f"the ranged read reported status {ranged.get('MultipartUploadStatus')!r}"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": final_etag}]},
    )
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    done, body = _read_part(s3, bucket, key, upload_id)
    assert done.get("MultipartUploadStatus") == "COMPLETED", (
        f"the completed upload reported status {done.get('MultipartUploadStatus')!r}"
    )
    assert body == final, f"the completed upload served {body!r}, expected {final!r}"
    assert done["ETag"] == final_etag, "the completed part's ETag is not the latest upload's"
    assert done["ContentLength"] == len(final), f"ContentLength {done['ContentLength']!r}"

    whole = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert whole == final, f"the object holds {whole!r}, expected the latest part's bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
