"""put-logging-configuration-bucket-without-the-waf-logs-prefix-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-logging-configuration-bucket-without-the-waf-logs-prefix-rejected"
GROUP = "logging-destination"
SERVICES = ["s3", "wafv2"]

_SCOPE = "REGIONAL"
_NO_CONFIGURATION = "AWS WAF couldn\u2019t perform the operation because your resource doesn\u2019t exist."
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


def _make_bucket(ctx, s3, name):
    """A private bucket of this check's own, emptied and deleted at the end."""
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_drop(lambda: _empty_then_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return f"arn:aws:s3:::{name}"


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


def _put_once_visible(waf, acl_arn, destination_arn):
    """PutLoggingConfiguration, repeated while WAF does not yet see the bucket just created."""
    for attempt in range(10):
        try:
            return waf.put_logging_configuration(
                LoggingConfiguration={
                    "ResourceArn": acl_arn,
                    "LogDestinationConfigs": [destination_arn],
                }
            )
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
    """WAF refuses an S3 log destination whose bucket name lacks the aws-waf-logs- prefix, attaches
    no bucket policy to it, while the same request naming a prefixed bucket is accepted.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/logging-s3.html
    """
    waf = ctx.client("wafv2")
    s3 = ctx.client("s3")
    acl_arn = _make_web_acl(ctx, waf, ctx.unique_name("sim2real-xsvc-acl-"))

    good_arn = _make_bucket(ctx, s3, ctx.unique_name("aws-waf-logs-sim2real-"))
    bad_name = ctx.unique_name("sim2real-xsvc-logs-")
    bad_arn = _make_bucket(ctx, s3, bad_name)

    ctx.on_cleanup(
        _drop(
            lambda: waf.delete_logging_configuration(ResourceArn=acl_arn),
            "WAFNonexistentItemException",
        )
    )
    accepted = _put_once_visible(waf, acl_arn, good_arn)["LoggingConfiguration"]
    assert accepted["LogDestinationConfigs"] == [good_arn], (
        f"the prefixed bucket was stored as {accepted['LogDestinationConfigs']!r}, "
        f"expected exactly that bucket's ARN"
    )
    read = waf.get_logging_configuration(ResourceArn=acl_arn)["LoggingConfiguration"]
    assert read["LogDestinationConfigs"] == [good_arn], (
        f"GetLoggingConfiguration names {read['LogDestinationConfigs']!r}, expected the prefixed bucket"
    )
    waf.delete_logging_configuration(ResourceArn=acl_arn)

    code, message = _refusal(lambda: _put_logging(waf, acl_arn, bad_arn))
    assert bad_arn in (message or ""), (
        f"the refusal message {message!r} does not name the refused destination ARN"
    )
    got = (code, message.replace(bad_arn, "<destination>"))
    expected = (
        "WAFInvalidParameterException",
        "Error reason: The ARN isn't valid. A valid ARN begins with arn: and includes other "
        "information separated by colons or slashes., field: LOG_DESTINATION, "
        "parameter: <destination>",
    )
    assert got == expected, f"an unprefixed bucket was refused with {got!r}, expected {expected!r}"

    after = _refusal(lambda: waf.get_logging_configuration(ResourceArn=acl_arn))
    assert after == ("WAFNonexistentItemException", _NO_CONFIGURATION), (
        f"after the refusal GetLoggingConfiguration answered {after!r}, expected no configuration"
    )
    policy = _refusal(lambda: s3.get_bucket_policy(Bucket=bad_name))
    assert policy == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
        f"the refused bucket's policy read answered {policy!r}, expected no policy at all"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
