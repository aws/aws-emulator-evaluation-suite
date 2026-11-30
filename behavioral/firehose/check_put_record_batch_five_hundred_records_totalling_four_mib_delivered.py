"""put-record-batch-five-hundred-records-totalling-four-mib-delivered."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-batch-five-hundred-records-totalling-four-mib-delivered"
GROUP = "data-plane"
SERVICES = ["firehose"]

_COUNT_MAX = 500
_CALL_MAX = 4 * 1024 * 1024
_TAG = [{"Key": "sim2real", "Value": "fh-batch-both-caps"}]


def _gone(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _wait_budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _records():
    """500 records, each led by its index, whose Data lengths sum to exactly 4 MiB."""
    sizes = [8389] * 496 + [8340] * 4
    assert sum(sizes) == _CALL_MAX and len(sizes) == _COUNT_MAX
    return [f"{i:04d}".encode() + bytes([0x41 + i % 26]) * (n - 4) for i, n in enumerate(sizes)]


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-fhbc-")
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
    name = ctx.unique_name("sim2real-fhbc-role-")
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
    name = ctx.unique_name("sim2real-fhbc-")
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
    """Bodies of the bucket's objects, unordered, once their sizes total expected_len."""
    end = time.monotonic() + _wait_budget(ctx, 300)
    total = 0
    while time.monotonic() < end:
        objs = [o for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                for o in p.get("Contents", [])]
        total = sum(o["Size"] for o in objs)
        if total >= expected_len:
            return [s3.get_object(Bucket=bucket, Key=o["Key"])["Body"].read() for o in objs]
        time.sleep(2)
    raise AssertionError(f"{total} of {expected_len} bytes reached the bucket before the wait ended")


def _split(bodies):
    """Each delivered record keyed by its 4-digit index prefix; a repeated index raises."""
    found = {}
    for body in bodies:
        pieces = re.findall(rb"\d{4}[A-Z]*", body)
        assert b"".join(pieces) == body, "an object holds bytes outside any indexed record"
        for piece in pieces:
            idx = int(piece[:4])
            assert idx not in found, f"record {idx} was delivered more than once"
            found[idx] = piece
    return found


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecordBatch accepts a call at both of its caps at once, 500 records totalling 4 MiB of
    Data, and delivers every record's bytes to S3 exactly once.

    Reference: https://docs.aws.amazon.com/firehose/latest/APIReference/API_PutRecordBatch.html
    """
    s3, iam, fh = ctx.client("s3"), ctx.client("iam"), ctx.client("firehose")
    bucket = _bucket(ctx, s3)
    stream = _stream(ctx, fh, bucket, _role(ctx, iam, bucket))

    batch = _records()
    resp = fh.put_record_batch(DeliveryStreamName=stream, Records=[{"Data": r} for r in batch])
    assert resp["FailedPutCount"] == 0, f"FailedPutCount was {resp['FailedPutCount']!r}, expected 0"
    rows = resp["RequestResponses"]
    assert len(rows) == _COUNT_MAX, f"{len(rows)} responses for {_COUNT_MAX} records"
    for n, row in enumerate(rows):
        assert "ErrorCode" not in row, f"accepted record {n} carries ErrorCode {row['ErrorCode']!r}"
        rid = row["RecordId"]
        assert isinstance(rid, str) and len(rid) >= 1, (
            f"record {n} has RecordId of type {type(rid).__name__} and length {len(rid)!r}"
        )
    distinct = len({row["RecordId"] for row in rows})
    assert distinct == _COUNT_MAX, f"{distinct} distinct RecordIds across {_COUNT_MAX} records"

    bodies = _delivered(ctx, s3, bucket, _CALL_MAX)
    total = sum(len(b) for b in bodies)
    assert total == _CALL_MAX, f"the bucket holds {total} bytes, expected {_CALL_MAX}"
    got = _split(bodies)
    assert sorted(got) == list(range(_COUNT_MAX)), (
        f"{len(got)} distinct record indexes delivered, expected 0..{_COUNT_MAX - 1}"
    )
    wrong = [i for i, rec in enumerate(batch) if got[i] != rec]
    assert not wrong, f"{len(wrong)} delivered records differ from their input, first {wrong[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
