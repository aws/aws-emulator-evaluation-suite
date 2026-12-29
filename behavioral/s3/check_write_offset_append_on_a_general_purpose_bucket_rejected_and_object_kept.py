"""write-offset-append-on-a-general-purpose-bucket-rejected-and-object-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "write-offset-append-on-a-general-purpose-bucket-rejected-and-object-kept"
GROUP = "object-append"
SERVICES = ["s3"]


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


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Appending with a write offset is an S3 Express One Zone feature: on a general purpose bucket
    it is refused both at the object's size and at 0 for a new key, and neither object changes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-append.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-gpappend-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "journal/day.log"
    original = b"entry one\n"
    s3.put_object(Bucket=bucket, Key=key, Body=original)

    code, msg = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key=key, Body=b"entry two\n", WriteOffsetBytes=len(original)))
    assert (code, msg) == ("NotImplemented", "A header you provided implies functionality that is not implemented"), (
        f"an append at the object's size on a general purpose bucket answered {(code, msg)!r}"
    )
    kept = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert kept == original, f"after the refused append the object reads {kept!r}"

    fresh = "journal/new.log"
    code0, msg0 = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key=fresh, Body=b"first", WriteOffsetBytes=0))
    assert (code0, msg0) == (code, msg), (
        f"an offset-0 append of a new key answered {(code0, msg0)!r}, not {(code, msg)!r}"
    )
    absent = _refusal(lambda: s3.get_object(Bucket=bucket, Key=fresh))[0]
    assert absent == "NoSuchKey", f"the refused offset-0 append left the new key reading {absent!r}"

    # The same write without the offset header is an ordinary overwrite.
    s3.put_object(Bucket=bucket, Key=key, Body=b"entry two\n")
    now = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert now == b"entry two\n", f"a plain PutObject after the refusals left {now!r}"
    listed = sorted(
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents") or []
    )
    assert listed == [key], f"the bucket lists {listed!r}, expected only {key!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
