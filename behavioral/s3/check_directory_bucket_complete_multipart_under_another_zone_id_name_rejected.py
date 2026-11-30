"""directory-bucket-complete-multipart-under-another-zone-id-name-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-complete-multipart-under-another-zone-id-name-rejected"
GROUP = "directory-bucket-naming"
SERVICES = ["s3"]

# Zone IDs that host S3 Express One Zone, per Region. A zone ID names the same physical zone in
# every account, unlike a zone name.
_EXPRESS_ZONES = {
    "us-east-1": ["use1-az4", "use1-az5", "use1-az6"],
    "us-east-2": ["use2-az1", "use2-az2"],
    "us-west-2": ["usw2-az1", "usw2-az3", "usw2-az4"],
    "eu-west-1": ["euw1-az1", "euw1-az3"],
    "eu-central-1": ["euc1-az1", "euc1-az2"],
    "ap-northeast-1": ["apne1-az1", "apne1-az4"],
}

_FIRST_PART = bytes(range(256)) * (5 * 1024 * 4)  # exactly 5 MiB, the smallest non-final part
_LAST_PART = b"closing-part:" * 77


def _plain_client(ctx):
    """S3 without an S3 Express session, for bucket-level calls on a directory bucket."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drain_and_delete(s3, plain, bucket):
    """Abort open uploads, delete every object, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        plain.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_directory_bucket(ctx, s3, plain, base, zones):
    """Create base--<zone>--x-s3 in the first zone that accepts it; return (name, zone)."""
    failures = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            plain.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            failures.append((zone, exc.response["Error"].get("Code")))
            continue
        ctx.on_cleanup(lambda b=name: _drain_and_delete(s3, plain, b))
        return name, zone
    raise AssertionError(f"no zone in {zones!r} accepted a directory bucket: {failures!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory bucket is addressed by base--zone-id--x-s3, so completing an upload under the same
    base with another zone ID is refused and leaves the upload open; the real name then completes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones and len(zones) >= 2, f"no two S3 Express zone IDs listed for {ctx.region!r}"
    s3 = ctx.client("s3")
    plain = _plain_client(ctx)
    base = ctx.unique_name("sim2real-dzmpu-")
    bucket, zone = _make_directory_bucket(ctx, s3, plain, base, zones)
    other_zone = next(z for z in zones if z != zone)
    wrong_name = f"{base}--{other_zone}--x-s3"
    key = "uploads/assembled.bin"

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(lambda: _abort_if_open(s3, bucket, key, upload_id))
    parts = []
    for number, body in ((1, _FIRST_PART), (2, _LAST_PART)):
        etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number,
                              Body=body)["ETag"]
        parts.append({"PartNumber": number, "ETag": etag})

    got = _refusal(lambda: plain.complete_multipart_upload(
        Bucket=wrong_name, Key=key, UploadId=upload_id, MultipartUpload={"Parts": parts}))
    assert got == ("NoSuchBucket", "The specified bucket does not exist."), (
        f"completing under the other zone's name gave {got!r}, expected NoSuchBucket"
    )

    open_ids = [u["UploadId"] for page in s3.get_paginator("list_multipart_uploads").paginate(
        Bucket=bucket) for u in page.get("Uploads") or [] if u["Key"] == key]
    assert open_ids == [upload_id], (
        f"after the refused completion the bucket lists {len(open_ids)} open upload(s) for the key, "
        "expected exactly the one started"
    )
    absent = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert absent[0] == "404", f"the key exists after the refused completion: {absent!r}"

    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                 MultipartUpload={"Parts": parts})
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    want = _FIRST_PART + _LAST_PART
    assert body == want, (
        f"the completed object reads {len(body)} bytes, expected the {len(want)}-byte concatenation"
    )


def _abort_if_open(s3, bucket, key, upload_id):
    """Abort the upload unless it already completed or its bucket is gone."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
