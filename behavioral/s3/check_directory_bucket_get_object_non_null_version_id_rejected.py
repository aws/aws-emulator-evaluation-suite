"""directory-bucket-get-object-non-null-version-id-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-get-object-non-null-version-id-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

# A well-formed version ID of the shape general purpose buckets mint.
_OTHER_VERSION = "3HL4kqtJlcpXroDTDmjVBH40Nrjfkd"

# Zone IDs that host S3 Express One Zone, per the documented Region table.
_EXPRESS_ZONES = {
    "us-east-1": "use1-az4 use1-az5 use1-az6",
    "us-east-2": "use2-az1 use2-az2",
    "us-west-1": "usw1-az1",
    "us-west-2": "usw2-az1 usw2-az3 usw2-az4",
    "eu-west-1": "euw1-az1 euw1-az3",
    "eu-central-1": "euc1-az1 euc1-az2",
    "ap-northeast-1": "apne1-az1 apne1-az4",
    "ap-northeast-2": "apne2-az3",
    "ap-southeast-1": "apse1-az1",
    "ap-southeast-2": "apse2-az1",
}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _drop(fn, *gone_codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone_codes:
            raise


def _remove_directory_bucket(objects, bucket_ops, bucket):
    pages = objects.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    for page in pages:
        for obj in page.get("Contents", []):
            objects.delete_object(Bucket=bucket, Key=obj["Key"])
    bucket_ops.delete_bucket(Bucket=bucket)


def _make_directory_bucket(ctx, bucket_ops, objects):
    """Create a directory bucket in the first documented S3 Express zone that accepts it."""
    zones = _EXPRESS_ZONES.get(ctx.region, "").split()
    assert zones, f"no documented S3 Express One Zone zone ID for region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-dbn-")
    refusals = []
    for zone in zones:
        name = f"{stem}--{zone}--x-s3"
        try:
            bucket_ops.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refusals.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda n=name: _drop(
            lambda: _remove_directory_bucket(objects, bucket_ops, n), "NoSuchBucket"))
        return name
    raise AssertionError(f"no documented zone accepted a directory bucket: {refusals!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A directory bucket serves GetObject for the null version ID only: any other VersionId is
    refused and the object stays readable, both plainly and as the null version.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html
    """
    bucket_ops = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    objects = ctx.client("s3")
    directory = _make_directory_bucket(ctx, bucket_ops, objects)
    payload = b"directory object body"
    objects.put_object(Bucket=directory, Key="item.bin", Body=payload)

    as_null = objects.get_object(Bucket=directory, Key="item.bin", VersionId="null")
    assert as_null["Body"].read() == payload, "GetObject with VersionId null did not return the body"

    got = _refusal(lambda: objects.get_object(
        Bucket=directory, Key="item.bin", VersionId=_OTHER_VERSION))
    assert got == ("InvalidArgument", "Invalid version id specified"), (
        f"GetObject with a non-null VersionId on a directory bucket answered {got!r}"
    )

    plain = objects.get_object(Bucket=directory, Key="item.bin")["Body"].read()
    assert plain == payload, f"after the refused read the object reads {plain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
