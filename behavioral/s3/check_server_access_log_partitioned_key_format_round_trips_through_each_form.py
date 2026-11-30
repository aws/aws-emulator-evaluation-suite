"""server-access-log-partitioned-key-format-round-trips-through-each-form."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "server-access-log-partitioned-key-format-round-trips-through-each-form"
GROUP = "server_access_logging"
SERVICES = ["s3"]


def _make_bucket(ctx, s3, prefix: str) -> str:
    """Create a uniquely named, tagged bucket in the run Region and register its removal."""
    name = ctx.unique_name(prefix)
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _remove_bucket(s3, name: str) -> None:
    """Switch off logging from the bucket, then empty and delete it; a missing bucket is done."""
    try:
        s3.put_bucket_logging(Bucket=name, BucketLoggingStatus={})
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=name, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _logging_read(ctx, s3, bucket: str, want: dict | None) -> dict | None:
    """GetBucketLogging's LoggingEnabled block, polled until it equals ``want`` or time runs short."""
    deadline = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 30.0))
    while True:
        seen = s3.get_bucket_logging(Bucket=bucket).get("LoggingEnabled")
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A log key format moves from partitioned by event time, to delivery time, to the simple form
    and off again; each read returns exactly the format last written and nothing of the one before.
    """
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    sink = _make_bucket(ctx, s3, "sim2real-logsink-")
    origin = _make_bucket(ctx, s3, "sim2real-logsrc-")
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ServerAccessLogDelivery",
            "Effect": "Allow",
            "Principal": {"Service": "logging.s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{sink}/access/*",
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:s3:::{origin}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }
    s3.put_bucket_policy(Bucket=sink, Policy=json.dumps(grant))

    by_event = {"TargetBucket": sink, "TargetPrefix": "access/",
                "TargetObjectKeyFormat": {"PartitionedPrefix": {"PartitionDateSource": "EventTime"}}}
    s3.put_bucket_logging(Bucket=origin, BucketLoggingStatus={"LoggingEnabled": by_event})
    seen = _logging_read(ctx, s3, origin, by_event)
    assert seen == by_event, f"after enabling event-time partitions the read gave {seen!r}"

    by_delivery = {"TargetBucket": sink, "TargetPrefix": "access/",
                   "TargetObjectKeyFormat": {"PartitionedPrefix": {"PartitionDateSource": "DeliveryTime"}}}
    s3.put_bucket_logging(Bucket=origin, BucketLoggingStatus={"LoggingEnabled": by_delivery})
    seen = _logging_read(ctx, s3, origin, by_delivery)
    assert seen == by_delivery, f"after switching to delivery-time partitions the read gave {seen!r}"

    simple = {"TargetBucket": sink, "TargetPrefix": "access/",
              "TargetObjectKeyFormat": {"SimplePrefix": {}}}
    s3.put_bucket_logging(Bucket=origin, BucketLoggingStatus={"LoggingEnabled": simple})
    seen = _logging_read(ctx, s3, origin, simple)
    assert seen == simple, f"after switching to the simple key format the read gave {seen!r}"

    s3.put_bucket_logging(Bucket=origin, BucketLoggingStatus={})
    seen = _logging_read(ctx, s3, origin, None)
    assert seen is None, f"after switching logging off the read still carried {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
