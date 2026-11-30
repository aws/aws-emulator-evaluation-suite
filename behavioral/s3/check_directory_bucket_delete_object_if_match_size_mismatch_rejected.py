"""directory-bucket-delete-object-if-match-size-mismatch-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-object-if-match-size-mismatch-rejected"
GROUP = "conditional-delete"
SERVICES = ["s3"]

_PRECONDITION = "At least one of the pre-conditions you specified did not hold"
_BODY = b"payload-of-exactly-31-bytes-ok!"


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
    stem = ctx.unique_name("sim2real-dsz-").lower()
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
    """A directory-bucket DeleteObject whose x-amz-if-match-size differs from the object's size is
    refused with 412 PreconditionFailed and leaves the bytes readable; the true size deletes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html
    """
    s3 = ctx.client("s3")
    bucket = _make_directory_bucket(ctx)
    key = "sized/item.bin"

    s3.put_object(Bucket=bucket, Key=key, Body=_BODY)
    size = s3.head_object(Bucket=bucket, Key=key)["ContentLength"]
    assert size == len(_BODY), f"stored size is {size!r}, wrote {len(_BODY)} bytes"

    got = _refusal(lambda: s3.delete_object(Bucket=bucket, Key=key, IfMatchSize=size + 1))
    assert got == ("PreconditionFailed", _PRECONDITION), (
        f"a delete conditioned on size {size + 1} for a {size}-byte object gave {got!r}"
    )

    survivor = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert survivor == _BODY, f"after the refused delete the object reads {survivor!r}"

    got = _refusal(lambda: s3.delete_object(Bucket=bucket, Key=key, IfMatchSize=size - 1))
    assert got == ("PreconditionFailed", _PRECONDITION), (
        f"a delete conditioned on the smaller size {size - 1} gave {got!r}"
    )

    status = s3.delete_object(Bucket=bucket, Key=key, IfMatchSize=size)[
        "ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"a delete conditioned on the true size {size} answered {status!r}"

    gone = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert gone == ("404", "Not Found"), f"after the matching delete, HeadObject answered {gone!r}"
    listed = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
    assert key not in listed, f"the deleted key is still listed: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
