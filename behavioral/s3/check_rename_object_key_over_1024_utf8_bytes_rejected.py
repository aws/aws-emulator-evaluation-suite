"""rename-object-key-over-1024-utf8-bytes-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-object-key-over-1024-utf8-bytes-rejected"
GROUP = "limits"
SERVICES = ["s3"]

_PREFIX = "nested/"
# "é" is two bytes in UTF-8: the limit counts bytes of the whole key, prefix included.
_AT_LIMIT = _PREFIX + "é" * 508 + "x"
_OVER_LIMIT = _PREFIX + "é" * 509


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _empty_and_delete(s3_data, s3_ctl, bucket: str) -> None:
    for page in s3_data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3_data.delete_object(Bucket=bucket, Key=obj["Key"])
    s3_ctl.delete_bucket(Bucket=bucket)


def _keys(s3, bucket: str) -> set:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return {obj["Key"] for page in pages for obj in page.get("Contents", [])}


def _directory_bucket(ctx, s3_data, s3_ctl) -> str:
    """Create a directory bucket in the first zone of the Region that offers one."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"]
    base = ctx.unique_name("sim2real-rnk-")
    refused = []
    for zone_id in sorted(z["ZoneId"] for z in zones):
        bucket = f"{base}--{zone_id}--x-s3"
        try:
            s3_ctl.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                },
            )
        except ClientError as exc:
            refused.append((zone_id, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3_data, s3_ctl, b),
                                 "NoSuchBucket"))
        return bucket
    raise AssertionError(f"no zone in {ctx.region} accepted a directory bucket: {refused!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RenameObject in a directory bucket accepts a new key of exactly 1,024 UTF-8 bytes, prefix
    included, and refuses one of 1,025 bytes, leaving the source object where it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-rename.html
    """
    s3 = ctx.client("s3")
    s3_ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    bucket = _directory_bucket(ctx, s3, s3_ctl)

    body = b"rename-length-bound"
    s3.put_object(Bucket=bucket, Key="first.txt", Body=body)
    s3.rename_object(Bucket=bucket, Key=_AT_LIMIT, RenameSource="first.txt")
    landed = s3.get_object(Bucket=bucket, Key=_AT_LIMIT)["Body"].read()
    assert landed == body, f"the 1,024-byte key holds {landed!r}, expected {body!r}"
    keys = _keys(s3, bucket)
    assert keys == {_AT_LIMIT}, (
        f"after the rename the bucket lists {len(keys)} key(s) of byte lengths "
        f"{sorted(len(k.encode()) for k in keys)!r}; expected only the 1,024-byte key"
    )

    s3.put_object(Bucket=bucket, Key="second.txt", Body=body)
    got = _refusal(lambda: s3.rename_object(Bucket=bucket, Key=_OVER_LIMIT, RenameSource="second.txt"))
    assert got == ("KeyTooLongError", "Your key is too long"), (
        f"RenameObject to a 1,025-byte key answered {got!r}"
    )
    kept = s3.get_object(Bucket=bucket, Key="second.txt")["Body"].read()
    assert kept == body, f"the source of the refused rename now holds {kept!r}, expected {body!r}"
    keys = _keys(s3, bucket)
    assert keys == {_AT_LIMIT, "second.txt"}, (
        f"after the refused rename the bucket lists key byte lengths "
        f"{sorted(len(k.encode()) for k in keys)!r}; expected 1,024 and the 10-byte source"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
