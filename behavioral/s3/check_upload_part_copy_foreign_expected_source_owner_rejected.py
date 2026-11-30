"""upload-part-copy-foreign-expected-source-owner-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-foreign-expected-source-owner-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

_SEED = b"part source owned by the caller\n" * 64


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call should have been refused but returned {got!r}")


def _tolerating(undo, *gone_codes: str):
    """A teardown that swallows only the resource's own not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _wipe(s3, bucket: str) -> None:
    """Abort open uploads, delete every version, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _part_numbers(s3, bucket: str, key: str, upload_id: str) -> list[int]:
    pages = s3.get_paginator("list_parts").paginate(Bucket=bucket, Key=key, UploadId=upload_id)
    return sorted(p["PartNumber"] for page in pages for p in page.get("Parts", []))


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """UploadPartCopy whose ExpectedSourceBucketOwner is not the source bucket's owner is refused
    with 403 AccessDenied and adds no part; with the real owner the part lands and assembles.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-upcowner-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_tolerating(lambda: _wipe(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="seed.dat", Body=_SEED)
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key="assembled.dat")["UploadId"]
    ctx.on_cleanup(
        _tolerating(
            lambda: s3.abort_multipart_upload(Bucket=bucket, Key="assembled.dat", UploadId=upload_id),
            "NoSuchUpload",
        )
    )
    other_owner = "111122223333"  # the documentation placeholder account
    source = {"Bucket": bucket, "Key": "seed.dat"}

    refused = _refusal(
        lambda: s3.upload_part_copy(
            Bucket=bucket,
            Key="assembled.dat",
            UploadId=upload_id,
            PartNumber=1,
            CopySource=source,
            ExpectedSourceBucketOwner=other_owner,
        )
    )
    assert refused == ("AccessDenied", "Access Denied", 403), (
        f"a part copy expecting another account to own the source answered {refused!r}, "
        "expected ('AccessDenied', 'Access Denied', 403)"
    )
    after_refusal = _part_numbers(s3, bucket, "assembled.dat", upload_id)
    assert after_refusal == [], f"the refused part copy left parts {after_refusal!r} on the upload"

    etag = s3.upload_part_copy(
        Bucket=bucket,
        Key="assembled.dat",
        UploadId=upload_id,
        PartNumber=1,
        CopySource=source,
        ExpectedSourceBucketOwner=ctx.account,
    )["CopyPartResult"]["ETag"]
    after_copy = _part_numbers(s3, bucket, "assembled.dat", upload_id)
    assert after_copy == [1], f"after the allowed part copy the upload lists parts {after_copy!r}"
    s3.complete_multipart_upload(
        Bucket=bucket,
        Key="assembled.dat",
        UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]},
    )
    body = s3.get_object(Bucket=bucket, Key="assembled.dat")["Body"].read()
    assert body == _SEED, f"the assembled object holds {len(body)} bytes, expected the {len(_SEED)}-byte seed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
