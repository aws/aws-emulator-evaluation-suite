"""put-bucket-logging-access-point-alias-target-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-logging-access-point-alias-target-rejected"
GROUP = "logging"
SERVICES = ["s3", "s3control"]


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _location(ctx, bucket: str) -> dict:
    kwargs = {"Bucket": bucket}
    if ctx.region and ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return kwargs


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_access_point(s3c, account: str, name: str) -> None:
    try:
        s3c.delete_access_point(AccountId=account, Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchAccessPoint":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _logging_once_enabled(ctx, s3, bucket: str) -> dict:
    """Poll GetBucketLogging until it reports LoggingEnabled; raise naming the last read."""
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30))
    while True:
        enabled = s3.get_bucket_logging(Bucket=bucket).get("LoggingEnabled")
        if enabled:
            return enabled
        if time.monotonic() > deadline:
            raise AssertionError(f"logging on the source bucket never read back enabled: {enabled!r}")
        time.sleep(1)


def _new_bucket(ctx, s3, prefix: str) -> str:
    bucket = ctx.unique_name(prefix)
    s3.create_bucket(**_location(ctx, bucket))
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An access point alias, usable as a bucket name for object writes, is refused as the
    server access log destination; the same call naming the alias's bucket is accepted."""
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")

    source = _new_bucket(ctx, s3, "sim2real-logsrc-")
    target = _new_bucket(ctx, s3, "sim2real-logdst-")
    s3.put_bucket_policy(Bucket=target, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ServerAccessLogDelivery",
            "Effect": "Allow",
            "Principal": {"Service": "logging.s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{target}/*",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{source}"},
            },
        }],
    }))

    ap_name = ctx.unique_name("sim2real-logap-")
    created = s3c.create_access_point(AccountId=ctx.account, Name=ap_name, Bucket=target)
    ctx.on_cleanup(lambda: _drop_access_point(s3c, ctx.account, ap_name))
    alias = created["Alias"]
    assert alias.endswith("-s3alias") and alias not in (ap_name, target), (
        f"alias {alias!r} does not carry the reserved -s3alias suffix"
    )

    s3.put_object(Bucket=alias, Key="through-alias.txt", Body=b"written via the alias")
    landed = s3.get_object(Bucket=target, Key="through-alias.txt")["Body"].read()
    assert landed == b"written via the alias", f"object written via alias read back {landed!r}"

    code, message = _refusal(lambda: s3.put_bucket_logging(
        Bucket=source,
        BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": alias, "TargetPrefix": "access/"}},
    ))
    assert (code, message) == (
        "InvalidTargetBucketForLogging", "The target bucket for logging does not exist"
    ), (
        f"logging to an access point alias answered {(code, message)!r}"
    )
    after_refusal = s3.get_bucket_logging(Bucket=source)
    assert "LoggingEnabled" not in after_refusal, (
        f"refused call still left logging enabled: {after_refusal.get('LoggingEnabled')!r}"
    )

    s3.put_bucket_logging(
        Bucket=source,
        BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": target, "TargetPrefix": "access/"}},
    )
    # Logging is switched off before the destination bucket is deleted.
    ctx.on_cleanup(lambda: s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={}))
    enabled = _logging_once_enabled(ctx, s3, source)
    assert enabled["TargetBucket"] == target, (
        f"logging read back a target of {len(enabled['TargetBucket'])} chars, not the bucket's name"
    )
    assert enabled["TargetPrefix"] == "access/", f"TargetPrefix read back {enabled['TargetPrefix']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
