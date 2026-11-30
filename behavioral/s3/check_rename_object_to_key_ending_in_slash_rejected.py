"""rename-object-to-key-ending-in-slash-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-object-to-key-ending-in-slash-rejected"
GROUP = "directory-bucket"
SERVICES = ["s3"]

_REFUSAL = ("InvalidRequest", "Both Key and SourceKey must not end in the delimiter")


def _bucket_api(ctx):
    """A client for bucket-level calls on a directory bucket, which take no Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _empty_and_delete(ctx, bucket: str) -> None:
    """Remove every object of the directory bucket, then the bucket; only NoSuchBucket means gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        _bucket_api(ctx).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _directory_bucket(ctx) -> str:
    """Create a directory bucket in the first zone of the region that hosts one."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    stem = ctx.unique_name("sim2real-ren-").lower()
    refused = {}
    for zone_id in sorted(z["ZoneId"] for z in zones):
        name = f"{stem}--{zone_id}--x-s3"
        try:
            _bucket_api(ctx).create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"}},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidBucketName":
                raise
            refused[zone_id] = exc.response["Error"].get("Message")
            continue
        ctx.on_cleanup(lambda b=name: _empty_and_delete(ctx, b))
        return name
    raise AssertionError(f"no zone of {ctx.region} accepted a directory bucket: {refused!r}")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming its response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _status(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return int(exc.response["ResponseMetadata"]["HTTPStatusCode"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RenameObject in a directory bucket refuses a destination key ending in '/', leaving the
    source in place and creating nothing, while the same rename to a plain key succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RenameObject.html
    """
    bucket = _directory_bucket(ctx)
    s3 = ctx.client("s3")
    body = b"quarterly figures"
    s3.put_object(Bucket=bucket, Key="inbox/report.txt", Body=body)

    got = _refusal(lambda: s3.rename_object(
        Bucket=bucket, Key="filed/", RenameSource="inbox/report.txt"))
    assert got == _REFUSAL, f"renaming onto 'filed/' gave {got!r}, expected {_REFUSAL!r}"
    assert _status(s3, bucket, "inbox/report.txt") == 200, "the refused rename removed its source"
    assert _status(s3, bucket, "filed/") == 404, "the refused rename created its destination"

    s3.rename_object(Bucket=bucket, Key="filed/report.txt",
                     RenameSource="inbox/report.txt")
    moved = s3.get_object(Bucket=bucket, Key="filed/report.txt")["Body"].read()
    assert moved == body, f"the renamed object holds {moved!r}, expected {body!r}"
    assert _status(s3, bucket, "inbox/report.txt") == 404, "the source key survived its rename"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
