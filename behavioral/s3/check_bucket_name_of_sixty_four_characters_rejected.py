"""bucket-name-of-sixty-four-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-name-of-sixty-four-characters-rejected"
GROUP = "bucket-naming"
SERVICES = ["s3"]

_LONGEST = 63


def _location(ctx) -> dict:
    if ctx.region == "us-east-1":
        return {}
    return {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}


def _remove_bucket(s3, name: str, *gone: str):
    """Empty and delete ``name``; only NoSuchBucket or the ``gone`` codes mean there is none."""

    def undo() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchBucket", *gone):
                raise

    return undo


def _listed_under(ctx, s3, prefix: str) -> list:
    """Bucket names under ``prefix``, polled until the control appears (ListBuckets may lag)."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(60.0, (left if left is not None else 60.0) - 30.0))
    while True:
        names = [
            b["Name"]
            for page in s3.get_paginator("list_buckets").paginate(Prefix=prefix)
            for b in page.get("Buckets", [])
        ]
        if prefix in names or time.monotonic() > deadline:
            return names
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(Code, Message, BucketName) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message"), err.get("BucketName")
    raise AssertionError(f"CreateBucket was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A general purpose bucket name of exactly 63 characters is created and usable, while the same
    name plus one character (64) is refused with InvalidBucketName and no bucket by that name exists.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
    """
    s3 = ctx.client("s3")
    stem = ctx.unique_name("sim2real-bnlen-")
    at_limit = stem + "0" * (_LONGEST - len(stem))
    over_limit = at_limit + "1"
    assert len(at_limit) == _LONGEST and len(over_limit) == _LONGEST + 1, (
        f"name lengths were {len(at_limit)} and {len(over_limit)}"
    )

    s3.create_bucket(Bucket=at_limit, **_location(ctx))
    ctx.on_cleanup(_remove_bucket(s3, at_limit))
    s3.put_bucket_tagging(Bucket=at_limit, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=at_limit, Key="probe.txt", Body=b"sixty-three")
    body = s3.get_object(Bucket=at_limit, Key="probe.txt")["Body"].read()
    assert body == b"sixty-three", f"the 63-character bucket served {body!r} for the object just written"

    # Registered before the call: it only acts if the refused create lands after all.
    ctx.on_cleanup(_remove_bucket(s3, over_limit, "InvalidBucketName"))
    got = _refusal(lambda: s3.create_bucket(Bucket=over_limit, **_location(ctx)))
    assert got == ("InvalidBucketName", "The specified bucket is not valid.", over_limit), (
        f"a 64-character name answered {got!r}"
    )

    # The 64-character name extends the 63-character one, so a listing under the longer name's
    # own 63-character prefix shows whether anything but the control was made.
    listed = _listed_under(ctx, s3, at_limit)
    assert listed == [at_limit], f"buckets listed under the 63-character name were {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
