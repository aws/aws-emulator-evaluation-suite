"""s3-directory-delete-objects-size-mismatch-fails-only-that-key."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-directory-delete-objects-size-mismatch-fails-only-that-key"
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
# DeleteObjects reports a failed precondition per entry with the status line as its Code.
_ENTRY_PRECONDITION = ("412 Precondition Failed", "At least one of the pre-conditions you specified did not hold")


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
    """In a directory-bucket DeleteObjects, an entry whose Size differs fails alone as
    a 412 Precondition Failed while the entry with the right Size is deleted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    zone = _ZONES.get(ctx.region)
    assert zone, f"no directory-bucket zone listed for region {ctx.region!r}"
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-dbt').lower()}--{zone}--x-s3"
    ctl.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(ctl, data, b))

    exact, stale = "batch/exact.txt", "batch/stale.txt"
    exact_body, stale_body = b"seven!!", b"twelve bytes"
    data.put_object(Bucket=bucket, Key=exact, Body=exact_body)
    data.put_object(Bucket=bucket, Key=stale, Body=stale_body)

    out = data.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [
            {"Key": exact, "Size": len(exact_body)},
            {"Key": stale, "Size": len(stale_body) - 1},
        ]},
    )
    deleted = sorted(d["Key"] for d in out.get("Deleted", []))
    assert deleted == [exact], f"Deleted held {deleted!r}, expected only {exact!r}"
    errors = [(e.get("Key"), e.get("Code"), e.get("Message")) for e in out.get("Errors", [])]
    assert errors == [(stale, *_ENTRY_PRECONDITION)], (
        f"Errors held {errors!r}, expected one '412 Precondition Failed' entry for {stale!r}"
    )

    left = [o["Key"] for o in data.list_objects_v2(Bucket=bucket, Prefix="batch/").get("Contents", [])]
    assert left == [stale], f"after the batch the bucket lists {left!r}, expected only {stale!r}"
    survivor = data.get_object(Bucket=bucket, Key=stale)["Body"].read()
    assert survivor == stale_body, f"the refused entry's bytes changed to {survivor!r}"

    retry = data.delete_objects(
        Bucket=bucket, Delete={"Objects": [{"Key": stale, "Size": len(stale_body)}]}
    )
    again = sorted(d["Key"] for d in retry.get("Deleted", []))
    assert again == [stale] and not retry.get("Errors"), (
        f"the corrected Size gave Deleted={again!r} Errors={retry.get('Errors')!r}"
    )
    gone = _refusal(lambda: data.head_object(Bucket=bucket, Key=stale))
    assert gone[0] == "404", f"HeadObject after the corrected batch gave {gone!r}, expected code '404'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
