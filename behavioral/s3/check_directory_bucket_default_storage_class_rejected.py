"""directory-bucket-default-storage-class-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-default-storage-class-rejected"
GROUP = "bucket-default-storage-class"
SERVICES = ["s3"]

# Zone ids are physical and the same in every account; these host S3 Express One Zone.
_ONE_ZONE_IDS = {
    "us-west-2": ["usw2-az1", "usw2-az3", "usw2-az4"],
    "us-east-1": ["use1-az4", "use1-az5", "use1-az6"],
    "us-east-2": ["use2-az1", "use2-az2"],
}

_UNIMPLEMENTED_MESSAGE = "The information you provided implies functionality that is not implemented."
_DISALLOWED_MESSAGE = "The specified method is not allowed against this resource."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it names a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _remove_objects_then_bucket(objects, buckets, bucket: str) -> None:
    for page in objects.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            objects.delete_object(Bucket=bucket, Key=item["Key"])
    buckets.delete_bucket(Bucket=bucket)


def _directory_bucket(ctx, buckets, objects) -> str:
    """Create a directory bucket in the first listed zone that accepts one."""
    zone_ids = _ONE_ZONE_IDS.get(ctx.region, [])
    assert zone_ids, f"no One Zone zone ids are known for region {ctx.region!r}"
    base = ctx.unique_name("sim2real-dscdir-")
    answers = []
    for zone_id in zone_ids:
        name = f"{base}--{zone_id}--x-s3"
        try:
            buckets.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            )
        except ClientError as exc:
            answers.append(f"{zone_id}: {exc.response['Error']['Code']}")
            continue
        ctx.on_cleanup(_teardown(
            lambda b=name: _remove_objects_then_bucket(objects, buckets, b), "NoSuchBucket"
        ))
        return name
    raise AssertionError(f"every zone refused a directory bucket: {answers!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A directory bucket has no default storage class: setting and reading one are refused and its
    objects stay EXPRESS_ONEZONE, while a general purpose bucket accepts the same setting.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketDefaultStorageClass.html
    """
    objects = ctx.client("s3")
    buckets = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    config = {"DefaultStorageClass": "INTELLIGENT_TIERING"}

    general = ctx.unique_name("sim2real-dscgp-")
    create = {"Bucket": general}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    buckets.create_bucket(**create)
    ctx.on_cleanup(_teardown(
        lambda: _remove_objects_then_bucket(objects, buckets, general), "NoSuchBucket"
    ))
    buckets.put_bucket_tagging(
        Bucket=general, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    buckets.put_bucket_default_storage_class(Bucket=general, DefaultStorageClassConfiguration=config)
    read = buckets.get_bucket_default_storage_class(Bucket=general)
    assert read["DefaultStorageClassConfiguration"] == config, (
        f"the general purpose bucket read its default back as {read!r}"
    )

    directory = _directory_bucket(ctx, buckets, objects)
    set_code, set_message = _refused(lambda: buckets.put_bucket_default_storage_class(
        Bucket=directory, DefaultStorageClassConfiguration=config
    ))
    assert set_code == "NotImplemented", f"setting a directory bucket's default gave {set_code!r}"
    assert set_message == _UNIMPLEMENTED_MESSAGE, f"the set refusal said {set_message!r}"
    read_code, read_message = _refused(
        lambda: buckets.get_bucket_default_storage_class(Bucket=directory)
    )
    assert read_code == "MethodNotAllowed", f"reading a directory bucket's default gave {read_code!r}"
    assert read_message == _DISALLOWED_MESSAGE, f"the read refusal said {read_message!r}"

    key = "batch/part-0001.json"
    objects.put_object(Bucket=directory, Key=key, Body=b'{"batch": 1}')
    stored = objects.head_object(Bucket=directory, Key=key).get("StorageClass")
    assert stored == "EXPRESS_ONEZONE", (
        f"an object in the directory bucket was stored as {stored!r} after the refused default"
    )
    objects.put_object(Bucket=general, Key=key, Body=b'{"batch": 1}')
    tiered = objects.head_object(Bucket=general, Key=key).get("StorageClass")
    assert tiered == "INTELLIGENT_TIERING", (
        f"the same object in the general purpose bucket was stored as {tiered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
