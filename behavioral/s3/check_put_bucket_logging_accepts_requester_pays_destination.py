"""put-bucket-logging-accepts-requester-pays-destination."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-logging-accepts-requester-pays-destination"
GROUP = "server-access-logging"
SERVICES = ["s3"]

_GONE = ("NoSuchBucket",)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _empty_and_delete(s3, name: str) -> None:
    """Delete every object the bucket holds (late log objects included), then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=name)


def _allow_log_delivery(ctx, s3, target: str, source: str) -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ServerAccessLogsDelivery",
            "Effect": "Allow",
            "Principal": {"Service": "logging.s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{target}/*",
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{source}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }
    s3.put_bucket_policy(Bucket=target, Policy=json.dumps(policy))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Requester Pays on a destination is not validated when logging is configured: the
    configuration is stored and read back, and the destination's payment setting is untouched.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/RequesterPaysBuckets.html
    """
    s3 = ctx.client("s3")
    source = ctx.unique_name("sim2real-logsrc-")
    target = ctx.unique_name("sim2real-logrp-")

    _new_bucket(ctx, s3, target)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, target), *_GONE))
    _allow_log_delivery(ctx, s3, target, source)
    _new_bucket(ctx, s3, source)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, source), *_GONE))
    ctx.on_cleanup(_teardown(
        lambda: s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={}), *_GONE))

    before = s3.get_bucket_logging(Bucket=source)
    assert "LoggingEnabled" not in before, (
        f"a new bucket already reported logging: {before.get('LoggingEnabled')!r}")

    s3.put_bucket_request_payment(
        Bucket=target, RequestPaymentConfiguration={"Payer": "Requester"})
    payer = s3.get_bucket_request_payment(Bucket=target)["Payer"]
    assert payer == "Requester", f"Requester Pays did not take on the destination: {payer!r}"

    prefix = "access/"
    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={
        "LoggingEnabled": {"TargetBucket": target, "TargetPrefix": prefix}})

    enabled = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled")
    assert enabled is not None, "logging into a Requester Pays destination did not read back"
    got = (enabled.get("TargetBucket"), enabled.get("TargetPrefix"))
    assert got == (target, prefix), (
        f"logging read back (bucket, prefix) {got!r}, expected the destination and {prefix!r}")

    payer = s3.get_bucket_request_payment(Bucket=target)["Payer"]
    assert payer == "Requester", (
        f"configuring logging changed the destination's payment setting to {payer!r}")

    target_logging = s3.get_bucket_logging(Bucket=target)
    assert "LoggingEnabled" not in target_logging, (
        f"the destination itself gained a logging configuration: {target_logging!r}")

    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={})
    after = s3.get_bucket_logging(Bucket=source)
    assert "LoggingEnabled" not in after, (
        f"an empty BucketLoggingStatus left logging on: {after.get('LoggingEnabled')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
