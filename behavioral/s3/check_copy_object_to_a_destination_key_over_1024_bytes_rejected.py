"""copy-object-to-a-destination-key-over-1024-bytes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-to-a-destination-key-over-1024-bytes-rejected"
GROUP = "limits"
SERVICES = ["s3"]

_MAX_KEY = 1024


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denied_with(fn) -> tuple:
    """(code, message) ``fn`` was refused with; raises when ``fn`` succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the copy should have been refused but returned {result!r}")


def _remove_all(s3, bucket: str) -> None:
    """Delete the objects the check wrote and then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CopyObject writes a copy under a destination key of exactly 1024 bytes, but a 1025-byte
    destination key is KeyTooLongError and nothing new appears beside the untouched source.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-keys.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpkey-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _remove_all(s3, bucket), "NoSuchBucket"))

    source = "src/report.csv"
    content = b"id,total\n1,40\n2,58\n"
    s3.put_object(Bucket=bucket, Key=source, Body=content)

    dest_ok = "d/" + "x" * (_MAX_KEY - 2)
    s3.copy_object(Bucket=bucket, Key=dest_ok, CopySource={"Bucket": bucket, "Key": source})
    copied = s3.get_object(Bucket=bucket, Key=dest_ok)["Body"].read()
    assert copied == content, f"the 1024-byte destination holds {copied!r}, not the source bytes"

    dest_long = "d/" + "x" * (_MAX_KEY - 1)
    got = _denied_with(lambda: s3.copy_object(
        Bucket=bucket, Key=dest_long, CopySource={"Bucket": bucket, "Key": source}))
    assert got == ("KeyTooLongError", "Your key is too long"), (
        f"a 1025-byte destination key drew {got!r}, expected KeyTooLongError 'Your key is too long'"
    )

    present = _keys(s3, bucket)
    assert present == sorted([source, dest_ok]), (
        f"bucket keys after the refusal have lengths {[len(k) for k in present]!r}, "
        f"expected the source and the 1024-byte copy only"
    )
    kept = s3.get_object(Bucket=bucket, Key=source)["Body"].read()
    assert kept == content, f"the source changed to {kept!r} after the refused copy"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
