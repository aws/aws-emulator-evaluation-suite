"""list-multipart-uploads-unterminated-prefix-on-directory-bucket-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-multipart-uploads-unterminated-prefix-on-directory-bucket-rejected"
GROUP = "directory_buckets"
SERVICES = ["s3"]

# S3 Express One Zone zone IDs in us-west-2, per the guide's Endpoints table.
_EXPRESS_ZONE_IDS = ("usw2-az1", "usw2-az3", "usw2-az4")
_UNTERMINATED = (
    "This bucket does not support a prefix that does not end in a delimiter. "
    "Specify a prefix path ending with a delimiter and try again."
)


def _sessionless(ctx):
    """Bucket create and delete on a directory bucket are sent without an S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an accepted call fails, naming what it listed."""
    try:
        listed = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got uploads {[u['Key'] for u in listed.get('Uploads', [])]!r}")


def _tear_down(admin, s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    try:
        admin.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory bucket refuses ListMultipartUploads with a prefix that does not end in the
    delimiter, while the same prefix ending in "/" lists the open upload under it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html
    """
    admin = _sessionless(ctx)
    s3 = ctx.client("s3")

    base, bucket, errors = ctx.unique_name("sim2real-lmu-"), None, []
    for zone_id in _EXPRESS_ZONE_IDS:
        candidate = f"{base}--{zone_id}--x-s3"
        try:
            admin.create_bucket(Bucket=candidate, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
            })
        except ClientError as exc:
            errors.append(exc.response["Error"]["Code"])
            continue
        ctx.on_cleanup(lambda b=candidate: _tear_down(admin, s3, b))
        bucket = candidate
        break
    assert bucket is not None, f"no zone of {_EXPRESS_ZONE_IDS!r} took a directory bucket: {errors!r}"

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key="reports/2024.csv")["UploadId"]

    listed = s3.list_multipart_uploads(Bucket=bucket, Prefix="reports/")
    found = [(u["Key"], u["UploadId"] == upload_id) for u in listed.get("Uploads", [])]
    assert found == [("reports/2024.csv", True)], (
        f"Prefix='reports/' listed {found!r}, expected the one open upload under it"
    )

    for prefix in ("reports", "reports/2024"):
        got = _refusal(lambda p=prefix: s3.list_multipart_uploads(Bucket=bucket, Prefix=p))
        assert got == ("InvalidRequest", _UNTERMINATED), (
            f"Prefix={prefix!r} gave {got!r}, expected ('InvalidRequest', {_UNTERMINATED!r})"
        )

    parts = s3.list_parts(Bucket=bucket, Key="reports/2024.csv", UploadId=upload_id)
    assert parts.get("UploadId") == upload_id and parts.get("Parts", []) == [], (
        "the open upload should still answer ListParts with no parts after the refused listings"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
