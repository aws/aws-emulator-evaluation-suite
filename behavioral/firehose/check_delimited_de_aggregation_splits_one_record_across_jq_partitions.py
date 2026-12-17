"""delimited-de-aggregation-splits-one-record-across-jq-partitions."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delimited-de-aggregation-splits-one-record-across-jq-partitions"
GROUP = "partitioning"
SERVICES = ["firehose"]

_OK_ROOT = "routed/"
_ERR_ROOT = "failed/"
_RECORD_ID = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_S3_ACTIONS = [
    "s3:AbortMultipartUpload", "s3:GetBucketLocation", "s3:GetObject",
    "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:PutObject",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-fhdp-dlm-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drain_and_drop(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drain_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects could not remove {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _delivery_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-fhdp-dlm-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": _S3_ACTIONS,
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"))
    return arn


def _create_stream(fh, name: str, destination: dict) -> None:
    # A new role's trust reaches Firehose some seconds after IAM answers; no read shows it.
    for attempt in range(10):
        try:
            fh.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=destination,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _remove_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} was still present 45 s after its delete")


def _until_active(fh, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"stream left CREATING for {status!r}: {desc.get('FailureDescription')!r}"
        assert time.monotonic() < deadline, f"stream still {status!r} after {budget_s} s"
        time.sleep(2)


def _objects(s3, bucket: str, seen: dict) -> dict:
    """Every delivered object, key -> body; ``seen`` caches bodies, since Firehose never rewrites one."""
    found = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key not in seen:
                seen[key] = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            found[key] = seen[key]
    return found


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/dev/buffering-hints.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A DELIMITED RecordDeAggregation processor splits one record on its base64-declared delimiter,
    and each JSON sub-record reaches the partition its own jq key names, delimiter stripped.

    Reference: https://docs.aws.amazon.com/firehose/latest/dev/dynamic-partitioning-multirecord-deaggergation.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")

    bucket = _new_bucket(ctx, s3)
    role_arn = _delivery_role(ctx, iam, bucket)
    stream = ctx.unique_name("sim2real-fhdp-dlm-")
    delimiter = b"#|#"
    destination = {
        "RoleARN": role_arn,
        "BucketARN": f"arn:aws:s3:::{bucket}",
        "Prefix": _OK_ROOT + "team=!{partitionKeyFromQuery:team}/",
        "ErrorOutputPrefix": _ERR_ROOT + "!{firehose:error-output-type}/",
        "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
        "DynamicPartitioningConfiguration": {"Enabled": True},
        "ProcessingConfiguration": {"Enabled": True, "Processors": [
            {"Type": "RecordDeAggregation", "Parameters": [
                {"ParameterName": "SubRecordType", "ParameterValue": "DELIMITED"},
                {"ParameterName": "Delimiter", "ParameterValue": base64.b64encode(delimiter).decode()},
            ]},
            {"Type": "MetadataExtraction", "Parameters": [
                {"ParameterName": "MetadataExtractionQuery", "ParameterValue": "{team: .team}"},
                {"ParameterName": "JsonParsingEngine", "ParameterValue": "JQ-1.6"},
            ]},
            {"Type": "AppendDelimiterToRecord", "Parameters": []},
        ]},
    }
    _create_stream(fh, stream, destination)
    ctx.on_cleanup(_teardown(lambda: _remove_stream(fh, stream), "ResourceNotFoundException"))
    _until_active(fh, stream, 240)

    teams = ["red", "green", "red"]
    parts = [json.dumps({"team": t, "n": i, "tag": ctx.unique_name("sub-")}).encode()
             for i, t in enumerate(teams)]
    rid = fh.put_record(DeliveryStreamName=stream, Record={"Data": delimiter.join(parts)})["RecordId"]
    assert isinstance(rid, str) and _RECORD_ID.fullmatch(rid), (
        f"the aggregate record's RecordId should be an opaque base64 token of at least 16 characters; "
        f"got {type(rid).__name__} of length {len(rid) if isinstance(rid, str) else 0}"
    )

    want = {f"{_OK_ROOT}team={t}/": sorted(p for p, pt in zip(parts, teams) if pt == t) for t in set(teams)}
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + cap
    bodies: dict = {}
    pause = 2.0
    while True:
        found = _objects(s3, bucket, bodies)
        got = {d: sorted(line for k, v in found.items() if k.startswith(d) for line in v.split(b"\n"))
               for d in want}
        if got == want or any(k.startswith(_ERR_ROOT) for k in found):
            break
        assert time.monotonic() < deadline, (
            f"after {cap:.0f} s the bucket held {sorted(found)!r}; partitions read {got!r}"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)

    errors = sorted(k for k in found if k.startswith(_ERR_ROOT))
    assert errors == [], f"sub-records were routed to the error output: {errors!r}"
    assert got == want, f"each partition should hold exactly its own sub-records: got {got!r}, want {want!r}"
    others = sorted(k for k in found if not any(k.startswith(d) for d in want))
    assert others == [], f"objects landed outside the two team partitions: {others!r}"
    delivered = b"".join(found.values())
    assert delimiter not in delivered, f"the aggregate delimiter survived into delivered bytes: {delivered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
