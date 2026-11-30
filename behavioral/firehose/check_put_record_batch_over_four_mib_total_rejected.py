"""put-record-batch-over-four-mib-total-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-batch-over-four-mib-total-rejected"
GROUP = "data-plane"
SERVICES = ["firehose"]

_RECORD_MAX = 1_024_000
_CALL_MAX = 4 * 1024 * 1024
_TAG = [{"Key": "sim2real", "Value": "fh-batch-total-over"}]


def _gone(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _wait_budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _records(total, fill_start):
    """Five records of distinct fill bytes whose Data lengths sum to ``total``."""
    sizes = [_RECORD_MAX] * 4 + [total - 4 * _RECORD_MAX]
    return [bytes([fill_start + i]) * n for i, n in enumerate(sizes)]


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-fhbo-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_then_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_gone(empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAG})
    return name


def _role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-fhbo-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "firehose.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"
    ))
    return arn


def _stream(ctx, fh, bucket, role_arn):
    name = ctx.unique_name("sim2real-fhbo-")
    dest = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "BufferingHints": {"SizeInMBs": 5, "IntervalInSeconds": 0},
        "CompressionFormat": "UNCOMPRESSED",
    }
    # A role created moments ago may not yet be assumable by the service.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=dest, Tags=_TAG,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))

    def delete_and_wait():
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
        end = time.monotonic() + 120
        while time.monotonic() < end:
            fh.describe_delivery_stream(DeliveryStreamName=name)
            time.sleep(2)
        raise AssertionError(f"stream {name} still present 120 s after its delete")

    ctx.on_cleanup(_gone(delete_and_wait, "ResourceNotFoundException"))
    end = time.monotonic() + _wait_budget(ctx, 180)
    status = None
    while time.monotonic() < end:
        status = fh.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return name
        assert status == "CREATING", f"stream reached {status!r} instead of ACTIVE"
        time.sleep(2)
    raise AssertionError(f"stream still {status!r} when the wait for ACTIVE ended")


def _delivered(ctx, s3, bucket, expected_len):
    """Concatenated bodies of the bucket's objects, in no set order, once they total expected_len."""
    end = time.monotonic() + _wait_budget(ctx, 300)
    total = 0
    while time.monotonic() < end:
        objs = [o for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                for o in p.get("Contents", [])]
        total = sum(o["Size"] for o in objs)
        if total >= expected_len:
            return b"".join(s3.get_object(Bucket=bucket, Key=o["Key"])["Body"].read() for o in objs)
        time.sleep(2)
    raise AssertionError(f"{total} of {expected_len} bytes reached the bucket before the wait ended")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecordBatch refuses a call whose records total one byte over 4 MiB and delivers none
    of them, while the same five records trimmed to exactly 4 MiB are accepted and delivered.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/limits.html
    """
    s3, iam, fh = ctx.client("s3"), ctx.client("iam"), ctx.client("firehose")
    bucket = _bucket(ctx, s3)
    stream = _stream(ctx, fh, bucket, _role(ctx, iam, bucket))

    over = _records(_CALL_MAX + 1, ord("a"))
    assert all(len(r) <= _RECORD_MAX for r in over), "every refused record is itself in range"
    got = _refusal(lambda: fh.put_record_batch(
        DeliveryStreamName=stream, Records=[{"Data": r} for r in over]))
    want = ("InvalidArgumentException", "Records size exceeds 4 MB limit")
    assert got == want, f"a 4 MiB + 1 byte batch answered {got!r}, expected {want!r}"

    at_limit = _records(_CALL_MAX, ord("A"))
    resp = fh.put_record_batch(DeliveryStreamName=stream, Records=[{"Data": r} for r in at_limit])
    assert resp["FailedPutCount"] == 0, f"the exactly-4 MiB batch had failures: {resp['FailedPutCount']!r}"
    assert len(resp["RequestResponses"]) == 5, (
        f"{len(resp['RequestResponses'])} responses for 5 records"
    )

    body = _delivered(ctx, s3, bucket, _CALL_MAX)
    assert len(body) == _CALL_MAX, (
        f"the bucket holds {len(body)} bytes; only the accepted batch's {_CALL_MAX} should arrive"
    )
    refused = sorted(set(body) & {r[0] for r in over})
    assert not refused, f"fill bytes of the refused batch reached the bucket: {refused!r}"
    counts = {chr(r[0]): body.count(r[0]) for r in at_limit}
    want_counts = {chr(r[0]): len(r) for r in at_limit}
    assert counts == want_counts, (
        f"per-record fill byte counts delivered {counts!r}, expected {want_counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
