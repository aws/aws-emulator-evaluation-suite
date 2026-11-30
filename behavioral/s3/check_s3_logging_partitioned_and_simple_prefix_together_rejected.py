"""s3-logging-partitioned-and-simple-prefix-together-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-logging-partitioned-and-simple-prefix-together-rejected"
GROUP = "server-access-logging"
SERVICES = ["s3"]


_MALFORMED = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    create = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _enabled(target: str, key_format: dict) -> dict:
    return {
        "LoggingEnabled": {
            "TargetBucket": target,
            "TargetPrefix": "access/",
            "TargetObjectKeyFormat": key_format,
        }
    }


def _key_format(s3, source: str, want: dict, budget_s: float) -> dict:
    """GetBucketLogging's TargetObjectKeyFormat, polled until it equals ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled", {})
        fmt = got.get("TargetObjectKeyFormat")
        if fmt == want or time.monotonic() > deadline:
            return fmt
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the logging configuration was accepted, answering {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Server access logging accepts a PartitionedPrefix key format and reads it back, but refuses
    one TargetObjectKeyFormat naming both PartitionedPrefix and SimplePrefix, keeping the old one.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_TargetObjectKeyFormat.html
    """
    s3 = ctx.client("s3")
    target = _bucket(ctx, s3, "sim2real-logdest-")
    source = _bucket(ctx, s3, "sim2real-logsrc-")
    s3.put_bucket_policy(Bucket=target, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "logging.s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{target}/access/*",
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{source}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }))
    ctx.on_cleanup(lambda: s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={}))
    budget = max(10.0, min(60.0, ctx.time_left() / 6))

    delivery = {"PartitionedPrefix": {"PartitionDateSource": "DeliveryTime"}}
    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus=_enabled(target, delivery))
    got = _key_format(s3, source, delivery, budget)
    assert got == delivery, f"GetBucketLogging key format {got!r}, expected {delivery!r}"

    refused = {
        "both formats": {"SimplePrefix": {}, "PartitionedPrefix": {"PartitionDateSource": "EventTime"}},
        "an unknown date source": {"PartitionedPrefix": {"PartitionDateSource": "ArrivalTime"}},
    }
    for label, key_format in refused.items():
        err = _refusal(
            lambda f=key_format: s3.put_bucket_logging(
                Bucket=source, BucketLoggingStatus=_enabled(target, f)
            )
        )
        assert err == _MALFORMED, f"{label} answered {err!r}, expected {_MALFORMED!r}"
        kept = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled", {})
        assert kept.get("TargetObjectKeyFormat") == delivery, (
            f"after refusing {label} the key format reads {kept.get('TargetObjectKeyFormat')!r}, "
            f"expected the earlier {delivery!r}"
        )
        assert kept.get("TargetBucket") == target, "the refused request changed the target bucket"

    # The legal neighbours of each refused body are accepted on their own.
    for key_format in ({"SimplePrefix": {}}, {"PartitionedPrefix": {"PartitionDateSource": "EventTime"}}):
        s3.put_bucket_logging(Bucket=source, BucketLoggingStatus=_enabled(target, key_format))
        got = _key_format(s3, source, key_format, budget)
        assert got == key_format, f"GetBucketLogging key format {got!r}, expected {key_format!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
