"""multipart-upload-carries-its-initiation-metadata-onto-the-completed-object."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-upload-carries-its-initiation-metadata-onto-the-completed-object"
GROUP = "multipart"
SERVICES = ["s3"]

_PART_ONE = b"ab" * (5 * 1024 * 1024 // 2)  # exactly 5 MiB: the minimum for a non-final part
_PART_TWO = b"final segment of the assembled object\n"
_META = {"stage": "assembled", "batch-number": "42"}
_PART_ETAG = re.compile(r'^"[0-9a-f]{32}"$')
_TWO_PART_ETAG = re.compile(r'^"[0-9a-f]{32}-2"$')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for u in page.get("Uploads", []):
            _teardown(
                lambda u=u: s3.abort_multipart_upload(
                    Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"]
                ),
                "NoSuchUpload",
            )()


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """User metadata, content headers and tags given when a multipart upload starts are on the object
    CompleteMultipartUpload assembles, as HeadObject, GetObject and GetObjectTagging read it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpmeta-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    key = "reports/assembled.csv"
    upload = s3.create_multipart_upload(
        Bucket=bucket,
        Key=key,
        Metadata=_META,
        ContentType="text/csv",
        ContentDisposition='attachment; filename="assembled.csv"',
        CacheControl="max-age=120",
        ContentLanguage="en-GB",
        Tagging="team=ledger&tier=gold",
    )
    upload_id = upload["UploadId"]
    assert isinstance(upload_id, str) and upload_id, (
        f"CreateMultipartUpload answered UploadId {type(upload_id).__name__} of length "
        f"{len(upload_id or '')}, expected a non-empty string"
    )
    ctx.on_cleanup(
        _teardown(
            lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
            "NoSuchUpload",
        )
    )

    parts = []
    for number, body in ((1, _PART_ONE), (2, _PART_TWO)):
        etag = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=body
        )["ETag"]
        assert _PART_ETAG.match(etag), (
            f"UploadPart {number} answered ETag {etag!r}, expected a quoted 32-digit hex digest"
        )
        parts.append({"PartNumber": number, "ETag": etag})
    completed = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )
    assert _TWO_PART_ETAG.match(completed.get("ETag", "")), (
        f"CompleteMultipartUpload answered ETag {completed.get('ETag')!r}, expected the "
        "multipart form of a quoted hex digest suffixed -2"
    )

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("Metadata") == _META, (
        f"HeadObject user metadata is {head.get('Metadata')!r}, expected {_META!r}"
    )
    headers = {
        "ContentType": head.get("ContentType"),
        "ContentDisposition": head.get("ContentDisposition"),
        "CacheControl": head.get("CacheControl"),
        "ContentLanguage": head.get("ContentLanguage"),
    }
    expected_headers = {
        "ContentType": "text/csv",
        "ContentDisposition": 'attachment; filename="assembled.csv"',
        "CacheControl": "max-age=120",
        "ContentLanguage": "en-GB",
    }
    assert headers == expected_headers, (
        f"HeadObject content headers are {headers!r}, expected {expected_headers!r}"
    )
    want_len = len(_PART_ONE) + len(_PART_TWO)
    assert head["ContentLength"] == want_len, (
        f"HeadObject reports length {head['ContentLength']!r}, expected {want_len}"
    )

    got = s3.get_object(Bucket=bucket, Key=key)
    body = got["Body"].read()
    assert hashlib.sha256(body).hexdigest() == hashlib.sha256(_PART_ONE + _PART_TWO).hexdigest(), (
        f"GetObject returned {len(body)} bytes that are not the two parts in order"
    )
    assert got.get("Metadata") == _META, (
        f"GetObject user metadata is {got.get('Metadata')!r}, expected {_META!r}"
    )

    tag_set = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    tags_read = {t["Key"]: t["Value"] for t in tag_set}
    assert tags_read == {"team": "ledger", "tier": "gold"}, (
        f"GetObjectTagging returned {tags_read!r}, expected the tags given at initiation"
    )

    pending = s3.list_multipart_uploads(Bucket=bucket).get("Uploads", [])
    assert [u for u in pending if u["UploadId"] == upload_id] == [], (
        "the completed upload is still listed as in progress"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
