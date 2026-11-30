"""directory-bucket-complete-multipart-with-nonconsecutive-part-numbers-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-complete-multipart-with-nonconsecutive-part-numbers-rejected"
GROUP = "directory-bucket-multipart"
SERVICES = ["s3"]

# Zone IDs that host S3 Express One Zone, per Region; IDs name the same physical zone in every account.
_EXPRESS_ZONES = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}
_KEY = "assembled.bin"
_MIN_PART = 5 * 1024 * 1024  # every part but the last must be at least 5 MiB
_REFUSAL = (
    "InvalidPartOrder",
    "The list of parts was not in ascending order or did not have consecutive part numbers. "
    "The parts list must be specified in order by part number, and must not have any gaps.",
)


def _fill(seed: int, size: int) -> bytes:
    block = bytes((seed * 31 + i) % 256 for i in range(4096))
    return (block * (size // len(block) + 1))[:size]


def _refusal(fn):
    """(code, message) of the error fn() raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {got.get('ETag', got)!r}")


def _drop_bucket(admin, data, bucket):
    """Abort every open upload, delete every object, then the bucket; NoSuchBucket means gone."""
    try:
        for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                data.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                data.delete_object(Bucket=bucket, Key=obj["Key"])
        admin.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_directory_bucket(ctx, admin, data):
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs listed for Region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-dbmpu-")
    errors = []
    for zone in zones:
        bucket = f"{stem}--{zone}--x-s3"
        try:
            admin.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            errors.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda b=bucket: _drop_bucket(admin, data, b))
        return bucket
    raise AssertionError(f"no zone accepted a directory bucket: {errors!r}")


def _stored_part_numbers(data, bucket, upload_id):
    numbers = []
    for page in data.get_paginator("list_parts").paginate(Bucket=bucket, Key=_KEY, UploadId=upload_id):
        numbers.extend(p["PartNumber"] for p in page.get("Parts") or [])
    return sorted(numbers)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory bucket refuses to complete a multipart upload from parts 1 and 3, keeps the upload
    and its parts, and completes it once part 2 fills the gap, joining the parts in number order.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-using-multipart-upload.html
    """
    admin = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _new_directory_bucket(ctx, admin, data)

    first, second, third = _fill(1, _MIN_PART), _fill(2, _MIN_PART), _fill(3, 2048)
    upload_id = data.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]
    etags = {}
    for number, chunk in ((1, first), (3, third)):
        etags[number] = data.upload_part(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number, Body=chunk)["ETag"]

    got = _refusal(lambda: data.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": n, "ETag": etags[n]} for n in (1, 3)]},
    ))
    assert got == _REFUSAL, f"completing from parts 1 and 3 answered {got!r}, want {_REFUSAL!r}"

    missing = _refusal(lambda: data.get_object(Bucket=bucket, Key=_KEY))
    assert missing == ("NoSuchKey", "The specified key does not exist."), (
        f"after the refusal a read of the key answered {missing!r}, want NoSuchKey"
    )
    numbers = _stored_part_numbers(data, bucket, upload_id)
    assert numbers == [1, 3], f"after the refusal the upload lists parts {numbers!r}, want [1, 3]"

    etags[2] = data.upload_part(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=2, Body=second)["ETag"]
    data.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": n, "ETag": etags[n]} for n in (1, 2, 3)]},
    )
    body = data.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    want = first + second + third
    assert len(body) == len(want), f"the completed object is {len(body)} bytes, want {len(want)}"
    assert body == want, "the completed object's bytes are not parts 1, 2 and 3 joined in number order"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
