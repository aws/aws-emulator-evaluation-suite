"""directory-bucket-delete-object-size-and-mtime-preconditions-rejected."""
from __future__ import annotations

import datetime

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-object-size-and-mtime-preconditions-rejected"
GROUP = "conditional-delete"
SERVICES = ["s3"]

# Availability Zone ids that host S3 Express One Zone directory buckets, per Region.
_ZONES = {"us-west-2": "usw2-az1", "us-east-1": "use1-az4"}
_FAILED = ("PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
_BODY = b"eleven byte"


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _head(s3, bucket: str, key: str):
    """HeadObject's answer, or its HTTP status when it is refused."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _drop_directory_bucket(control, data, bucket: str) -> None:
    """Delete every object, then the directory bucket; a bucket already gone is fine."""
    try:
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                data.delete_object(Bucket=bucket, Key=obj["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In a directory bucket, DeleteObject conditioned on a wrong size or modification time is
    412 PreconditionFailed and keeps the object; matching values delete it, and the same
    condition on the deleted key is NoSuchKey.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html
    """
    zone = _ZONES.get(ctx.region)
    assert zone, f"no directory-bucket Availability Zone id is known for Region {ctx.region!r}"
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-dcd-')}--{zone}--x-s3"
    control.create_bucket(Bucket=bucket, CreateBucketConfiguration={
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"}})
    ctx.on_cleanup(lambda: _drop_directory_bucket(control, s3, bucket))

    key = "ledger/entry.bin"
    s3.put_object(Bucket=bucket, Key=key, Body=_BODY)
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == len(_BODY), f"stored size is {head['ContentLength']!r}"
    modified = head["LastModified"]

    got = _refusal(lambda: s3.delete_object(Bucket=bucket, Key=key, IfMatchSize=len(_BODY) + 1))
    assert got == _FAILED, f"DeleteObject with a size one byte too large gave {got!r}"
    earlier = modified - datetime.timedelta(days=1)
    got = _refusal(lambda: s3.delete_object(Bucket=bucket, Key=key, IfMatchLastModifiedTime=earlier))
    assert got == _FAILED, f"DeleteObject with a modification time a day early gave {got!r}"

    kept = _head(s3, bucket, key)
    assert isinstance(kept, dict) and kept["ETag"] == head["ETag"], (
        f"after two refused deletes the object reads {kept!r}, expected it unchanged")
    assert s3.get_object(Bucket=bucket, Key=key)["Body"].read() == _BODY, (
        "the object's bytes changed after the refused deletes")

    done = s3.delete_object(Bucket=bucket, Key=key, IfMatchSize=len(_BODY),
                            IfMatchLastModifiedTime=modified)
    assert done["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeleteObject with the object's own size and time answered {done['ResponseMetadata']!r}")
    gone = _head(s3, bucket, key)
    assert gone == 404, f"after the matching delete HeadObject answered {gone!r}, expected 404"

    got = _refusal(lambda: s3.delete_object(Bucket=bucket, Key=key, IfMatchSize=len(_BODY)))
    assert got == ("NoSuchKey", "The specified key does not exist."), (
        f"a size-conditioned delete of the deleted key gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
