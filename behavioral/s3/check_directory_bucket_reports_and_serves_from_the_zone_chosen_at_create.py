"""directory-bucket-reports-and-serves-from-the-zone-chosen-at-create."""
from __future__ import annotations

import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-reports-and-serves-from-the-zone-chosen-at-create"
GROUP = "directory-buckets"
SERVICES = ["s3"]

# Zone IDs that host S3 Express One Zone, per Region, from the user guide's table.
_EXPRESS_ZONES = {
    "us-east-1": ["use1-az4", "use1-az5", "use1-az6"],
    "us-east-2": ["use2-az1", "use2-az2"],
    "us-west-2": ["usw2-az1", "usw2-az3", "usw2-az4"],
    "eu-west-1": ["euw1-az1", "euw1-az3"],
    "eu-central-1": ["euc1-az1", "euc1-az2"],
    "ap-northeast-1": ["apne1-az1", "apne1-az4"],
}


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A directory bucket lives in the Availability Zone its creator picked: HeadBucket names that
    zone ID and its Region, the bucket lists, and it stores and serves EXPRESS_ONEZONE objects; a
    deleted key is then NoSuchKey, and a deleted bucket refuses a write with NoSuchBucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-Endpoints.html
    """
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs are listed for Region {ctx.region!r}"
    zone = zones[-1]
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")

    base = ctx.unique_name("sim2real-dzone-").lower()
    bucket = f"{base}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    ctx.on_cleanup(lambda: _drop_directory_bucket(control, s3, bucket))

    head = control.head_bucket(Bucket=bucket)
    located = {k: head.get(k) for k in ("BucketLocationType", "BucketLocationName", "BucketRegion")}
    assert located == {
        "BucketLocationType": "AvailabilityZone",
        "BucketLocationName": zone,
        "BucketRegion": ctx.region,
    }, f"HeadBucket located the directory bucket at {located!r}"

    listed = {
        b["Name"]
        for page in control.get_paginator("list_directory_buckets").paginate()
        for b in page["Buckets"]
    }
    assert bucket in listed, f"ListDirectoryBuckets omits the new bucket among {len(listed)} listed"

    key = "zone/object.bin"
    payload = uuid.uuid4().bytes * 64
    s3.put_object(Bucket=bucket, Key=key, Body=payload)
    got = s3.get_object(Bucket=bucket, Key=key)
    body = got["Body"].read()
    assert body == payload, f"GetObject returned {len(body)} bytes, not the {len(payload)} written"
    assert got.get("StorageClass") == "EXPRESS_ONEZONE", (
        f"the object reports StorageClass {got.get('StorageClass')!r}, expected 'EXPRESS_ONEZONE'"
    )

    s3.delete_object(Bucket=bucket, Key=key)
    gone_key = _error(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert gone_key == ("NoSuchKey", "The specified key does not exist."), (
        f"GetObject of the deleted key gave {gone_key!r}"
    )

    control.delete_bucket(Bucket=bucket)
    head_code = _error(lambda: control.head_bucket(Bucket=bucket))[0]
    assert head_code == "404", (
        f"HeadBucket on the deleted directory bucket gave {head_code!r}, expected '404'"
    )
    refused_put = _error(lambda: s3.put_object(Bucket=bucket, Key=key, Body=payload))
    assert refused_put == ("NoSuchBucket", "The specified bucket does not exist."), (
        f"PutObject into the deleted directory bucket gave {refused_put!r}"
    )


def _error(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_directory_bucket(control, s3, bucket):
    """Delete every object and then the directory bucket; NoSuchBucket means it is gone already."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
