"""server-access-log-key-format-naming-both-forms-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "server-access-log-key-format-naming-both-forms-rejected"
GROUP = "server_access_logging"
SERVICES = ["s3"]


def _refused(fn) -> tuple:
    """(HTTP status, code, message) of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message")
    raise AssertionError(f"the request was accepted although it names two key formats: {answer!r}")


def _drop(s3, bucket: str) -> None:
    """Turn logging off, delete every object version, then the bucket; NoSuchBucket means gone."""
    try:
        s3.put_bucket_logging(Bucket=bucket, BucketLoggingStatus={})
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_bucket(ctx, s3, stem: str) -> str:
    name = ctx.unique_name(stem)
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _settled(ctx, s3, bucket: str, expected: dict) -> dict | None:
    """Poll GetBucketLogging until LoggingEnabled equals ``expected``, bounded by the time left."""
    stop = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 30.0))
    while True:
        current = s3.get_bucket_logging(Bucket=bucket).get("LoggingEnabled")
        if current == expected or time.monotonic() > stop:
            return current
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log key format may name only one of SimplePrefix and PartitionedPrefix: a request with
    both is refused and the partitioned format already in force stays exactly as it was.
    """
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    target = _new_bucket(ctx, s3, "sim2real-lkfdst-")
    source = _new_bucket(ctx, s3, "sim2real-lkfsrc-")
    s3.put_bucket_policy(Bucket=target, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "logging.s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{target}/server/*",
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:s3:::{source}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }))

    # The legal neighbour: the partitioned form on its own is accepted and read back.
    partitioned = {"TargetBucket": target, "TargetPrefix": "server/",
                   "TargetObjectKeyFormat": {"PartitionedPrefix": {"PartitionDateSource": "EventTime"}}}
    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={"LoggingEnabled": partitioned})
    current = _settled(ctx, s3, source, partitioned)
    assert current == partitioned, f"the partitioned key format alone read back as {current!r}"

    both = {"TargetBucket": target, "TargetPrefix": "server/",
            "TargetObjectKeyFormat": {"SimplePrefix": {},
                                      "PartitionedPrefix": {"PartitionDateSource": "DeliveryTime"}}}
    got = _refused(lambda: s3.put_bucket_logging(
        Bucket=source, BucketLoggingStatus={"LoggingEnabled": both}))
    assert got == (400, "MalformedXML",
                   "The XML you provided was not well-formed or did not validate against our "
                   "published schema"), f"a key format naming both forms was answered {got!r}"

    after = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled")
    assert after == partitioned, (
        f"the refused request changed the stored logging configuration to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
