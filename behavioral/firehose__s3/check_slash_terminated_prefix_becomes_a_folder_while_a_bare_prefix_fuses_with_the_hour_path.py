"""slash-terminated-prefix-becomes-a-folder-while-a-bare-prefix-fuses-with-the-hour-path."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "slash-terminated-prefix-becomes-a-folder-while-a-bare-prefix-fuses-with-the-hour-path"
GROUP = "firehose-delivery"
SERVICES = ["firehose", "s3"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _undo(fn, *gone_codes: str):
    """Cleanup calling ``fn``; only the resource's own not-found codes count as done."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _empty_and_remove(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-pfx-").lower()
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_undo(lambda b=bucket: _empty_and_remove(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    return bucket


def _delivery_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-pfx-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected form: {arn!r}"
    )
    write = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="write-bucket", PolicyDocument=json.dumps(write))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-bucket"),
                         "NoSuchEntity"))
    return arn


def _remove_stream(fh, name: str) -> None:
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still present 240 s after its delete")


def _open_stream(ctx, fh, role_arn: str, bucket: str, prefix: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-pfx-")
    dest = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": prefix,
        "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0},
        "CompressionFormat": "UNCOMPRESSED",
    }
    # The new role is retried on its first use until IAM has propagated it to Firehose.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                      ExtendedS3DestinationConfiguration=dest, Tags=_TAGS)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda n=name: _remove_stream(fh, n))
    deadline = time.monotonic() + 300
    while True:
        status = fh.describe_delivery_stream(DeliveryStreamName=name)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return name
        assert status == "CREATING", f"stream {name!r} reached {status!r}, expected ACTIVE"
        assert time.monotonic() < deadline, f"stream {name!r} not ACTIVE within 300 s"
        time.sleep(2)


def _first_key(s3, bucket: str, start: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        found = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=start) for o in page.get("Contents", [])]
        if found:
            assert len(found) == 1, f"expected one object under {start!r}, got {found!r}"
            return found[0]
        assert time.monotonic() < deadline, f"nothing delivered under {start!r} in {budget_s} s"
        time.sleep(2)


def _hours_between(lo: datetime.datetime, hi: datetime.datetime) -> set[str]:
    hours, t = set(), lo.replace(minute=0, second=0, microsecond=0)
    while t <= hi:
        hours.add(t.strftime("%Y/%m/%d/%H"))
        t += datetime.timedelta(hours=1)
    return hours


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A Prefix ending in "/" becomes its own folder above the UTC hour path, while the same text
    without the slash is fused with the year into one folder name; each object holds its record.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/s3-prefixes.html
    """
    s3, iam, fh = ctx.client("s3"), ctx.client("iam"), ctx.client("firehose")
    bucket = _make_bucket(ctx, s3)
    role_arn = _delivery_role(ctx, iam, bucket)

    folder, bare = "folder-logs/", "bare-logs"
    slashed_stream = _open_stream(ctx, fh, role_arn, bucket, folder)
    bare_stream = _open_stream(ctx, fh, role_arn, bucket, bare)
    for stream, prefix in ((slashed_stream, folder), (bare_stream, bare)):
        stored = fh.describe_delivery_stream(DeliveryStreamName=stream)[
            "DeliveryStreamDescription"]["Destinations"][0]["ExtendedS3DestinationDescription"]
        assert stored["Prefix"] == prefix, f"stored Prefix {stored['Prefix']!r} != {prefix!r}"

    before = datetime.datetime.now(datetime.timezone.utc)
    bodies = {slashed_stream: f"slashed record {CHECK}", bare_stream: f"bare record {CHECK}"}
    for stream, body in bodies.items():
        fh.put_record(DeliveryStreamName=stream, Record={"Data": body.encode()})

    left = ctx.time_left()
    budget = 300.0 if left is None else max(30.0, min(300.0, left - 120))
    slashed_key = _first_key(s3, bucket, folder, budget)
    bare_key = _first_key(s3, bucket, bare, budget)
    after = datetime.datetime.now(datetime.timezone.utc)
    hours = _hours_between(before, after)

    m = re.fullmatch(rf"{re.escape(folder)}(\d{{4}}/\d\d/\d\d/\d\d)/"
                     rf"{re.escape(slashed_stream)}-\d+-.+", slashed_key)
    assert m, f"slash-terminated prefix key {slashed_key!r} is not <prefix>YYYY/MM/DD/HH/<stream>-"
    assert m.group(1) in hours, f"hour path {m.group(1)!r} outside the put window {sorted(hours)!r}"
    m = re.fullmatch(rf"{re.escape(bare)}(\d{{4}}/\d\d/\d\d/\d\d)/"
                     rf"{re.escape(bare_stream)}-\d+-.+", bare_key)
    assert m, f"bare prefix key {bare_key!r} is not <prefix>YYYY/MM/DD/HH/<stream>- with no slash"
    assert m.group(1) in hours, f"hour path {m.group(1)!r} outside the put window {sorted(hours)!r}"

    top = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    folders = {p["Prefix"] for p in top.get("CommonPrefixes", [])}
    year_folder = bare + bare_key[len(bare):].split("/", 1)[0] + "/"
    assert folders == {folder, year_folder}, (
        f"top-level folders {sorted(folders)!r}, expected {sorted({folder, year_folder})!r}"
    )
    assert "Contents" not in top, f"objects at the bucket root: {top.get('Contents')!r}"

    for key, stream in ((slashed_key, slashed_stream), (bare_key, bare_stream)):
        got = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
        assert got == bodies[stream], f"object {key!r} holds {got!r}, expected {bodies[stream]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
