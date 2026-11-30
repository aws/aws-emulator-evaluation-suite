"""s3-directory-delete-object-if-match-size-on-an-absent-key-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-directory-delete-object-if-match-size-on-an-absent-key-rejected"
GROUP = "conditional-delete"
SERVICES = ["s3"]

# Zonal AZ IDs that host directory buckets, per the S3 Express One Zone Regions table.
_ZONES = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-1": "usw1-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "eu-central-1": "euc1-az1",
    "ap-northeast-1": "apne1-az1",
    "ap-southeast-1": "apse1-az1",
    "ap-southeast-2": "apse2-az1",
}
_NO_SUCH_KEY = ("NoSuchKey", "The specified key does not exist.")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _empty_and_drop(ctl, data, bucket):
    """Remove every object left in the directory bucket, then the bucket; only NoSuchBucket is gone."""
    try:
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                data.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        ctl.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A directory-bucket DeleteObject carrying x-amz-if-match-size on a key that does not exist is
    refused as NoSuchKey, while the same delete without the precondition answers 204.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html
    """
    zone = _ZONES.get(ctx.region)
    assert zone, f"no directory-bucket zone listed for region {ctx.region!r}"
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-dab').lower()}--{zone}--x-s3"
    ctl.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(ctl, data, b))

    neighbour = "inbox/kept.bin"
    payload = bytes(range(32))
    data.put_object(Bucket=bucket, Key=neighbour, Body=payload)

    missing = "inbox/never-written.bin"
    got = _refusal(lambda: data.delete_object(Bucket=bucket, Key=missing, IfMatchSize=len(payload)))
    assert got == _NO_SUCH_KEY, f"conditional delete of an absent key gave {got!r}, expected {_NO_SUCH_KEY!r}"

    probe = _refusal(lambda: data.head_object(Bucket=bucket, Key=missing))
    assert probe[0] == "404", f"HeadObject of the absent key gave {probe!r}, expected code '404'"
    keys = [o["Key"] for o in data.list_objects_v2(Bucket=bucket, Prefix="inbox/").get("Contents", [])]
    assert keys == [neighbour], f"listing after the refusal was {keys!r}, expected only {neighbour!r}"
    read = data.get_object(Bucket=bucket, Key=neighbour)["Body"].read()
    assert read == payload, f"the neighbouring object changed: {read!r}"

    plain = data.delete_object(Bucket=bucket, Key=missing)
    status = plain["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"the same delete without the precondition answered HTTP {status!r}, expected 204"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
