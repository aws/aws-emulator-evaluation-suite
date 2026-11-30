"""directory-bucket-delete-objects-last-modified-time-mismatch-entry-rejected."""

from __future__ import annotations

from datetime import timedelta

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-objects-last-modified-time-mismatch-entry-rejected"
GROUP = "conditional-delete"
SERVICES = ["s3"]

_MATCHED_BODY = b"removed when its size matches"
_GUARDED_BODY = b"stays because the batch names the wrong size"
# A directory bucket reports a refused batch entry by its HTTP status line, not a code word.
_ENTRY_CODE = "412 Precondition Failed"
_PRECONDITION_MESSAGE = "At least one of the pre-conditions you specified did not hold"


def _control_plane(ctx):
    """A client for bucket-level calls on a directory bucket, which take no Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises."""
    try:
        call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded where a refusal was expected")


def _drop_directory_bucket(ctx, s3, bucket):
    """Delete every object, then the directory bucket; only NoSuchBucket means already gone."""
    try:
        keys = [
            obj["Key"]
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for obj in page.get("Contents", [])
        ]
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        _control_plane(ctx).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_directory_bucket(ctx, s3):
    """Create a directory bucket in the first available zone that offers S3 Express."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"]
    zone_ids = sorted(z["ZoneId"] for z in zones)
    assert zone_ids, "no available zone in the region"
    answers = {}
    for zone_id in zone_ids:
        name = f"{ctx.unique_name('sim2real-dbt-')}--{zone_id}--x-s3"
        try:
            _control_plane(ctx).create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            answers[zone_id] = exc.response["Error"]["Code"]
            continue
        ctx.on_cleanup(lambda b=name: _drop_directory_bucket(ctx, s3, b))
        return name
    raise AssertionError(f"no zone accepted a directory bucket: {answers!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In a directory-bucket DeleteObjects, an entry whose LastModifiedTime is not the object's fails
    alone as a 412 Precondition Failed entry and keeps its object; the matching entry is deleted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = _make_directory_bucket(ctx, s3)
    matched, guarded = "batch/matched.bin", "batch/guarded.bin"

    s3.put_object(Bucket=bucket, Key=matched, Body=_MATCHED_BODY)
    s3.put_object(Bucket=bucket, Key=guarded, Body=_GUARDED_BODY)
    matched_value = s3.head_object(Bucket=bucket, Key=matched)["LastModified"]
    guarded_value = s3.head_object(Bucket=bucket, Key=guarded)["LastModified"]

    answer = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": matched, "LastModifiedTime": matched_value},
        {"Key": guarded, "LastModifiedTime": guarded_value - timedelta(days=1)},
    ]})
    deleted = sorted(d["Key"] for d in answer.get("Deleted", []))
    errors = [(e.get("Key"), e.get("Code"), e.get("Message")) for e in answer.get("Errors", [])]
    assert deleted == [matched], f"Deleted named {deleted!r}, expected only the matched key"
    assert errors == [(guarded, _ENTRY_CODE, _PRECONDITION_MESSAGE)], (
        f"Errors were {errors!r}, expected one entry for the guarded key with code {_ENTRY_CODE!r}"
    )

    listed = sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in page.get("Contents", [])
    )
    assert listed == [guarded], f"after the batch the bucket lists {listed!r}"
    kept = s3.get_object(Bucket=bucket, Key=guarded)["Body"].read()
    assert kept == _GUARDED_BODY, f"the guarded object now reads {kept!r}"

    retry = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": guarded, "LastModifiedTime": guarded_value},
    ]})
    again = sorted(d["Key"] for d in retry.get("Deleted", []))
    assert again == [guarded] and not retry.get("Errors"), (
        f"the batch with the guarded key's true value answered Deleted={again!r} "
        f"Errors={retry.get('Errors')!r}"
    )
    gone = _refusal(lambda: s3.get_object(Bucket=bucket, Key=guarded))
    assert gone == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the guarded key after its matched delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
