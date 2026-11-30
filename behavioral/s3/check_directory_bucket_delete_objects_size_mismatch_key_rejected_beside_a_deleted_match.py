"""directory-bucket-delete-objects-size-mismatch-key-rejected-beside-a-deleted-match."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-objects-size-mismatch-key-rejected-beside-a-deleted-match"
GROUP = "conditional-delete"
SERVICES = ["s3"]

# A per-key DeleteObjects error carries the status line as its Code, unlike DeleteObject.
_BATCH_CODE = "412 Precondition Failed"
_PRECONDITION = "At least one of the pre-conditions you specified did not hold"
_BODIES = {"batch/short.txt": b"ten bytes!", "batch/longer.txt": b"exactly twenty bytes"}


def _bucket_api(ctx):
    """Client for bucket-level calls on a directory bucket, which take no S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _empty_and_remove(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errs = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errs:
                    raise RuntimeError(f"{len(errs)} object(s) survived emptying: {errs[:2]!r}")
        _bucket_api(ctx).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_directory_bucket(ctx) -> str:
    """A one-zone directory bucket in the first zone of the region that accepts one."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    stem = ctx.unique_name("sim2real-dbs-").lower()
    refusals = []
    for zone_id in sorted(z["ZoneId"] for z in zones)[:6]:
        name = f"{stem}--{zone_id}--x-s3"
        try:
            _bucket_api(ctx).create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refusals.append((zone_id, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda b=name: _empty_and_remove(ctx, b))
        return name
    raise AssertionError(f"no zone in {ctx.region} accepted a directory bucket: {refusals!r}")


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In a directory-bucket DeleteObjects batch the key whose Size condition holds is deleted,
    while the key whose Size differs is reported as a 412 error and survives byte for byte.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = _make_directory_bucket(ctx)
    short, longer = "batch/short.txt", "batch/longer.txt"
    for key, data in _BODIES.items():
        s3.put_object(Bucket=bucket, Key=key, Body=data)

    out = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": short, "Size": len(_BODIES[short])},
        {"Key": longer, "Size": len(_BODIES[longer]) + 5},
    ]})
    deleted = sorted(d["Key"] for d in out.get("Deleted", []))
    assert deleted == [short], f"Deleted lists {deleted!r}; only {short!r} met its Size condition"
    errors = [(e["Key"], e["Code"], e["Message"]) for e in out["Errors"]]
    assert errors == [(longer, _BATCH_CODE, _PRECONDITION)], (
        f"Errors for the batch were {errors!r}"
    )

    remaining = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket)["Contents"])
    assert remaining == [longer], f"after the batch the bucket lists {remaining!r}"
    kept = s3.get_object(Bucket=bucket, Key=longer)["Body"].read()
    assert kept == _BODIES[longer], f"the refused key now reads {kept!r}"
    gone = _refusal(lambda: s3.head_object(Bucket=bucket, Key=short))
    assert gone == ("404", "Not Found"), f"the deleted key answered HeadObject with {gone!r}"

    again = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": longer, "Size": len(_BODIES[longer])},
    ]})
    assert [d["Key"] for d in again.get("Deleted", [])] == [longer], (
        f"retrying with the true size gave Deleted={again.get('Deleted')!r}, "
        f"Errors={again.get('Errors')!r}"
    )
    assert "Contents" not in s3.list_objects_v2(Bucket=bucket), "the bucket still lists objects"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
