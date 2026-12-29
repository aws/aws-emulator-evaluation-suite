"""create-parallel-data-missing-s3-object-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-parallel-data-missing-s3-object-rejected"
GROUP = "parallel-data"
SERVICES = ["s3", "translate"]

_IMPORT_WAIT_S = 1200.0
_GONE_WAIT_S = 240.0
_SETTLED = ("ACTIVE", "FAILED")
_BODY = '"en","es"\n"Good evening.","Buenas noches."\n'.encode("utf-8")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _cap(ctx, wanted: float, margin: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _until_settled(ctx, translate, name: str) -> dict:
    cap = _cap(ctx, _IMPORT_WAIT_S, 300.0)
    deadline = time.monotonic() + cap
    while True:
        props = translate.get_parallel_data(Name=name)["ParallelDataProperties"]
        if props["Status"] in _SETTLED:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"parallel data still {props['Status']!r} after {cap:.0f}s")
        time.sleep(2)


def _discard(ctx, translate, name: str) -> None:
    """Delete a parallel data resource once settled and wait until it no longer reads back."""
    try:
        _until_settled(ctx, translate, name)
        translate.delete_parallel_data(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _cap(ctx, _GONE_WAIT_S, 30.0)
    while True:
        try:
            translate.get_parallel_data(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"parallel data still reads back {_GONE_WAIT_S:.0f}s after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateParallelData naming a key absent from the caller's own bucket is refused at once
    with InvalidRequestException and creates nothing; the same call on a stored key is accepted.

    Reference: https://docs.aws.amazon.com/translate/latest/APIReference/API_CreateParallelData.html
    """
    s3 = ctx.client("s3")
    translate = ctx.client("translate")

    bucket = ctx.unique_name("sim2real-xsvc-trpdneg-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    stored, absent = "pairs/stored.csv", "pairs/never-written.csv"
    s3.put_object(Bucket=bucket, Key=stored, Body=_BODY, ContentType="text/csv")
    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key=absent))
    assert missing[0] == "404", f"the absent key answered {missing!r} to HeadObject"

    refused_name = ctx.unique_name("sim2real-xsvc-trpdneg-")
    ctx.on_cleanup(lambda n=refused_name: _discard(ctx, translate, n))
    got = _refusal(lambda: translate.create_parallel_data(
        Name=refused_name, ParallelDataConfig={"S3Uri": f"s3://{bucket}/{absent}", "Format": "CSV"},
        ClientToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert got == ("InvalidRequestException",
                   "INPUT_BUCKET_NOT_FOUND: The provided input S3 bucket does not exist."), (
        f"a missing S3 object drew {got!r}")
    absent_read = _refusal(lambda: translate.get_parallel_data(Name=refused_name))
    assert absent_read[0] == "ResourceNotFoundException", (
        f"the refused name reads back as {absent_read!r}")

    # Control: the identical request naming the object that exists is accepted and imports.
    accepted_name = ctx.unique_name("sim2real-xsvc-trpdneg-")
    ctx.on_cleanup(lambda n=accepted_name: _discard(ctx, translate, n))
    created = translate.create_parallel_data(
        Name=accepted_name, ParallelDataConfig={"S3Uri": f"s3://{bucket}/{stored}", "Format": "CSV"},
        ClientToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    assert created["Status"] in ("CREATING", "ACTIVE"), f"control create answered {created['Status']!r}"
    props = _until_settled(ctx, translate, accepted_name)
    assert (props["Status"], props.get("ImportedRecordCount")) == ("ACTIVE", 1), (
        f"control import ended {(props['Status'], props.get('ImportedRecordCount'))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
