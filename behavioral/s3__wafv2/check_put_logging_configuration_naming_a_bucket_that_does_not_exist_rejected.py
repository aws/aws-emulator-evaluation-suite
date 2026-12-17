"""put-logging-configuration-naming-a-bucket-that-does-not-exist-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-logging-configuration-naming-a-bucket-that-does-not-exist-rejected"
GROUP = "logging-destination"
SERVICES = ["s3", "wafv2"]

_SCOPE = "REGIONAL"
_NO_CONFIGURATION = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."
_TAG = {"Key": "sim2real", "Value": CHECK}


def _drop(undo, *gone_codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _empty_then_delete(s3, name):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        doomed = [
            {"Key": o["Key"], "VersionId": o["VersionId"]}
            for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=name, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=name)


def _make_web_acl(ctx, waf, name):
    made = waf.create_web_acl(
        Name=name,
        Scope=_SCOPE,
        DefaultAction={"Allow": {}},
        Rules=[],
        VisibilityConfig={
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": name.replace("-", ""),
        },
        Tags=[_TAG],
    )["Summary"]

    def _delete():
        token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=made["Id"])["LockToken"]
        waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=made["Id"], LockToken=token)

    ctx.on_cleanup(_drop(_delete, "WAFNonexistentItemException"))
    return made["ARN"]


def _put_logging(waf, acl_arn, destination_arn):
    return waf.put_logging_configuration(
        LoggingConfiguration={"ResourceArn": acl_arn, "LogDestinationConfigs": [destination_arn]}
    )


def _put_once_visible(waf, acl_arn, bucket_arn):
    """The identical request, repeated while WAF does not yet see the bucket just created."""
    for attempt in range(10):
        try:
            return _put_logging(waf, acl_arn, bucket_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFNonexistentItemException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A correctly prefixed S3 log destination that does not exist yet is refused and stores no
    configuration; once the bucket is created the identical request is accepted.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/logging-s3.html
    """
    waf = ctx.client("wafv2")
    s3 = ctx.client("s3")
    acl_arn = _make_web_acl(ctx, waf, ctx.unique_name("sim2real-xsvc-acl-"))
    bucket = ctx.unique_name("aws-waf-logs-sim2real-")
    bucket_arn = f"arn:aws:s3:::{bucket}"

    ctx.on_cleanup(
        _drop(
            lambda: waf.delete_logging_configuration(ResourceArn=acl_arn),
            "WAFNonexistentItemException",
        )
    )
    absent = _refusal(lambda: s3.head_bucket(Bucket=bucket))
    assert absent[0] == "404", f"the bucket name was expected to be free, HeadBucket gave {absent!r}"

    got = _refusal(lambda: _put_logging(waf, acl_arn, bucket_arn))
    expected = ("WAFNonexistentItemException", _NO_CONFIGURATION)
    assert got == expected, f"a missing bucket was refused with {got!r}, expected {expected!r}"

    after = _refusal(lambda: waf.get_logging_configuration(ResourceArn=acl_arn))
    assert after == ("WAFNonexistentItemException", _NO_CONFIGURATION), (
        f"after the refusal GetLoggingConfiguration answered {after!r}, expected no configuration"
    )

    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_drop(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    accepted = _put_once_visible(waf, acl_arn, bucket_arn)["LoggingConfiguration"]
    assert accepted["LogDestinationConfigs"] == [bucket_arn], (
        f"the created bucket was stored as {accepted['LogDestinationConfigs']!r}, expected its ARN"
    )
    read = waf.get_logging_configuration(ResourceArn=acl_arn)["LoggingConfiguration"]
    assert read["ResourceArn"] == acl_arn and read["LogDestinationConfigs"] == [bucket_arn], (
        f"GetLoggingConfiguration answered {read!r}, expected the web ACL logging to the new bucket"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
