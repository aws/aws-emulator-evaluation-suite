"""append-offset-zero-creates-a-missing-object-and-is-refused-once-it-exists."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "append-offset-zero-creates-a-missing-object-and-is-refused-once-it-exists"
GROUP = "directory-bucket-append"
SERVICES = ["s3"]

# A directory bucket is created in one named Availability Zone ID that offers S3 Express One Zone.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "ap-northeast-1": "apne1-az1",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(control, data, bucket: str) -> None:
    """Remove each object through the session client, then the bucket through the control client."""
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents") or []:
            data.delete_object(Bucket=bucket, Key=obj["Key"])
    control.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {out!r}")


def _body(s3, bucket: str, key: str) -> bytes:
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An append at offset 0 creates a key that does not exist, a non-zero offset on a missing key
    creates nothing, and offset 0 on the now-existing object is refused without overwriting it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-append.html
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no S3 Express One Zone Availability Zone ID is listed for {ctx.region!r}"
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-azc-').lower()}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(control, s3, bucket), "NoSuchBucket"))

    key = "streams/segment.log"
    code, msg = _refusal(
        lambda: s3.put_object(Bucket=bucket, Key=key, Body=b"orphan", WriteOffsetBytes=6)
    )
    assert (code, msg) == ("NoSuchKey", "The specified key does not exist."), (
        f"an append at offset 6 to a missing key answered {(code, msg)!r}"
    )
    missing = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key))[0]
    assert missing == "NoSuchKey", f"after the refused append, reading the key gave {missing!r}"

    first = b"opening-line\n"
    s3.put_object(Bucket=bucket, Key=key, Body=first, WriteOffsetBytes=0)
    assert _body(s3, bucket, key) == first, "an append at offset 0 did not create the object"

    code, msg = _refusal(
        lambda: s3.put_object(Bucket=bucket, Key=key, Body=b"replacement", WriteOffsetBytes=0)
    )
    assert (code, msg) == (
        "InvalidWriteOffset",
        "The write offset value that you specified does not match the current object size.",
    ), f"offset 0 on an existing {len(first)}-byte object answered {(code, msg)!r}"
    assert _body(s3, bucket, key) == first, "the refused offset-0 append changed the object"

    second = b"second-line\n"
    s3.put_object(Bucket=bucket, Key=key, Body=second, WriteOffsetBytes=len(first))
    whole = _body(s3, bucket, key)
    assert whole == first + second, f"after appending at the object's size it reads {whole!r}"
    listed = {
        o["Key"]: (o["Size"], o.get("StorageClass"))
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents") or []
    }
    assert listed == {key: (len(first + second), "EXPRESS_ONEZONE")}, (
        f"the bucket lists {listed!r}, expected only {key!r} at {len(first + second)} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
