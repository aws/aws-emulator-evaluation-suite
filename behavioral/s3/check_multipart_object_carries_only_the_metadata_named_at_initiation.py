"""multipart-object-carries-only-the-metadata-named-at-initiation."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-object-carries-only-the-metadata-named-at-initiation"
GROUP = "multipart"
SERVICES = ["s3"]

_PART_ONE = b"m" * (5 * 1024 * 1024)
_PART_TWO = b"tail-of-the-object\n" * 64


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every version and pending upload left in ``bucket``, then the bucket."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _upload(s3, bucket: str, key: str, **initiation) -> str:
    """Run a two-part upload of the fixed body; return the completed object's ETag."""
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key, **initiation)["UploadId"]
    parts = []
    for number, chunk in ((1, _PART_ONE), (2, _PART_TWO)):
        etag = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=chunk
        )["ETag"]
        parts.append({"PartNumber": number, "ETag": etag})
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )
    return done["ETag"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A multipart object takes its user metadata and content headers from CreateMultipartUpload
    alone; a later upload of the same key that names none leaves the new version without them.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpmd-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "exports/batch.csv"
    metadata = {"pipeline-stage": "final", "row-count": "1088"}
    _upload(
        s3, bucket, key,
        Metadata=metadata,
        ContentType="text/csv",
        ContentDisposition='attachment; filename="batch.csv"',
    )
    first = s3.head_object(Bucket=bucket, Key=key)
    assert first["Metadata"] == metadata, (
        f"the completed object's user metadata is {first['Metadata']!r}, expected {metadata!r}"
    )
    assert first["ContentType"] == "text/csv", f"ContentType is {first['ContentType']!r}"
    assert first["ContentDisposition"] == 'attachment; filename="batch.csv"', (
        f"ContentDisposition is {first.get('ContentDisposition')!r}"
    )
    assert first["ContentLength"] == len(_PART_ONE) + len(_PART_TWO), (
        f"ContentLength is {first['ContentLength']!r}"
    )

    _upload(s3, bucket, key)
    second = s3.head_object(Bucket=bucket, Key=key)
    assert second["VersionId"] != first["VersionId"], "the second upload did not add a version"
    assert second["Metadata"] == {}, (
        f"an upload initiated with no metadata carries {second['Metadata']!r}"
    )
    assert second["ContentType"] == "binary/octet-stream", (
        f"an upload initiated with no ContentType stored {second['ContentType']!r}"
    )
    assert "ContentDisposition" not in second, (
        f"an upload initiated with no ContentDisposition stored {second.get('ContentDisposition')!r}"
    )

    earlier = s3.get_object(Bucket=bucket, Key=key, VersionId=first["VersionId"])
    body = earlier["Body"].read()
    assert hashlib.sha256(body).hexdigest() == hashlib.sha256(_PART_ONE + _PART_TWO).hexdigest(), (
        f"the first version's body ({len(body)} bytes) is not the two parts joined"
    )
    assert earlier["Metadata"] == metadata, (
        f"the first version's metadata changed to {earlier['Metadata']!r} after the second upload"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
