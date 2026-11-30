"""server-access-log-partition-date-source-outside-its-values-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "server-access-log-partition-date-source-outside-its-values-rejected"
GROUP = "server_access_logging"
SERVICES = ["s3"]


def _rejection(call) -> tuple:
    """Status, code and message of the error ``call`` raises; raises itself if the call succeeds."""
    try:
        reply = call()
    except ClientError as exc:
        body = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], body["Code"], body.get("Message")
    raise AssertionError(f"an unknown partition date source was accepted: {reply!r}")


def _destroy(s3, bucket: str) -> None:
    """Logging off, versions removed, bucket deleted; only NoSuchBucket counts as already gone."""
    try:
        s3.put_bucket_logging(Bucket=bucket, BucketLoggingStatus={})
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _bucket(ctx, s3, label: str) -> str:
    bucket = ctx.unique_name(label)
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _destroy(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _read_until(ctx, s3, bucket: str, target: dict) -> dict | None:
    """LoggingEnabled once it matches ``target``; returns the last read when the bound expires."""
    limit = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 30.0))
    while True:
        block = s3.get_bucket_logging(Bucket=bucket).get("LoggingEnabled")
        if block == target or time.monotonic() > limit:
            return block
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PartitionDateSource takes only EventTime or DeliveryTime: any other value is refused and
    the delivery-time partitioning already configured is left untouched.
    """
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    store = _bucket(ctx, s3, "sim2real-pdsdst-")
    watched = _bucket(ctx, s3, "sim2real-pdssrc-")
    s3.put_bucket_policy(Bucket=store, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "logging.s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{store}/requests/*",
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:s3:::{watched}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }))

    # DeliveryTime is the legal neighbour of the refused value.
    delivery = {"TargetBucket": store, "TargetPrefix": "requests/",
                "TargetObjectKeyFormat": {"PartitionedPrefix": {"PartitionDateSource": "DeliveryTime"}}}
    s3.put_bucket_logging(Bucket=watched, BucketLoggingStatus={"LoggingEnabled": delivery})
    block = _read_until(ctx, s3, watched, delivery)
    assert block == delivery, f"delivery-time partitioning read back as {block!r}"

    unknown = {"TargetBucket": store, "TargetPrefix": "requests/",
               "TargetObjectKeyFormat": {"PartitionedPrefix": {"PartitionDateSource": "ArrivalTime"}}}
    got = _rejection(lambda: s3.put_bucket_logging(
        Bucket=watched, BucketLoggingStatus={"LoggingEnabled": unknown}))
    assert got == (400, "MalformedXML",
                   "The XML you provided was not well-formed or did not validate against our "
                   "published schema"), f"PartitionDateSource ArrivalTime was answered {got!r}"

    kept = s3.get_bucket_logging(Bucket=watched).get("LoggingEnabled")
    assert kept == delivery, f"after the refusal the logging configuration reads {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
