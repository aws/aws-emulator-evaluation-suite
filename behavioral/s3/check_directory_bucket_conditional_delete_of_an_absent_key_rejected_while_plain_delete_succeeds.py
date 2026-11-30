"""directory-bucket-conditional-delete-of-an-absent-key-rejected-while-plain-delete-succeeds."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-conditional-delete-of-an-absent-key-rejected-while-plain-delete-succeeds"
GROUP = "conditional-delete"
SERVICES = ["s3"]

_BODY = b"kept until all three conditions match"
_NO_KEY = "The specified key does not exist."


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
    stem = ctx.unique_name("sim2real-dcm-").lower()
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
    """In a directory bucket a DeleteObject with a size or modified-time condition on a missing key
    is refused NoSuchKey while a plain delete answers 204; all three conditions delete a present
    key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html
    """
    s3 = ctx.client("s3")
    bucket = _make_directory_bucket(ctx)
    present, absent = "cond/present.txt", "cond/never-written.txt"

    s3.put_object(Bucket=bucket, Key=present, Body=_BODY)
    head = s3.head_object(Bucket=bucket, Key=present)

    plain = s3.delete_object(Bucket=bucket, Key=absent)["ResponseMetadata"]["HTTPStatusCode"]
    assert plain == 204, f"an unconditional delete of an absent key answered {plain!r}"

    for cond in ({"IfMatchSize": head["ContentLength"]},
                 {"IfMatchLastModifiedTime": head["LastModified"]}):
        got = _refusal(lambda c=cond: s3.delete_object(Bucket=bucket, Key=absent, **c))
        assert got == ("NoSuchKey", _NO_KEY), (
            f"a delete of an absent key conditioned on {sorted(cond)} gave {got!r}"
        )

    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key=absent))
    assert missing == ("404", "Not Found"), f"the absent key answered HeadObject with {missing!r}"
    listed = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket)["Contents"])
    assert listed == [present], f"after deletes of an absent key the bucket lists {listed!r}"

    status = s3.delete_object(
        Bucket=bucket, Key=present, IfMatch=head["ETag"],
        IfMatchSize=head["ContentLength"], IfMatchLastModifiedTime=head["LastModified"],
    )["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"a delete with all three matching conditions answered {status!r}"
    gone = _refusal(lambda: s3.head_object(Bucket=bucket, Key=present))
    assert gone == ("404", "Not Found"), f"after the combined delete, HeadObject answered {gone!r}"
    assert "Contents" not in s3.list_objects_v2(Bucket=bucket), "the bucket still lists objects"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
