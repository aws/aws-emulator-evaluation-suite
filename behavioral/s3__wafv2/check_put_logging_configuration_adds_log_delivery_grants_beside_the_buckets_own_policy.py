"""put-logging-configuration-adds-log-delivery-grants-beside-the-buckets-own-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-logging-configuration-adds-log-delivery-grants-beside-the-buckets-own-policy"
GROUP = "logging-destination"
SERVICES = ["s3", "wafv2"]

_SCOPE = "REGIONAL"
_DELIVERY = "delivery.logs.amazonaws.com"
_OWN_SID = "OwnAccountReadsOverTls"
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


def _as_list(value):
    return value if isinstance(value, list) else [value]


def _delivery_statement(statements, action):
    """The one statement granting the log delivery service ``action``."""
    found = [
        st
        for st in statements
        if st.get("Effect") == "Allow"
        and _DELIVERY in _as_list(st.get("Principal", {}).get("Service", []))
        and action in _as_list(st.get("Action", []))
    ]
    assert len(found) == 1, (
        f"expected one statement granting {_DELIVERY} {action}, found {len(found)}: {statements!r}"
    )
    return found[0]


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
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Enabling logging to an S3 bucket the caller owns adds log-delivery grants scoped to the
    caller's account and Region to the bucket policy, and keeps the statement the bucket had.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/logging-s3.html
    """
    waf = ctx.client("wafv2")
    s3 = ctx.client("s3")
    acl_arn = _make_web_acl(ctx, waf, ctx.unique_name("sim2real-xsvc-acl-"))
    bucket = ctx.unique_name("aws-waf-logs-sim2real-")
    bucket_arn = f"arn:aws:s3:::{bucket}"

    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_drop(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    own = {
        "Sid": _OWN_SID,
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "s3:GetObject",
        "Resource": f"{bucket_arn}/*",
        "Condition": {"Bool": {"aws:SecureTransport": "true"}},
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [own]}))

    ctx.on_cleanup(
        _drop(
            lambda: waf.delete_logging_configuration(ResourceArn=acl_arn),
            "WAFNonexistentItemException",
        )
    )
    _put_once_visible(waf, acl_arn, bucket_arn)

    statements = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    kept = [st for st in statements if st.get("Sid") == _OWN_SID]
    assert kept == [own], f"the bucket's own statement became {kept!r}, expected it unchanged"
    assert len(statements) == 3, (
        f"expected the own statement plus two delivery grants, the policy holds {statements!r}"
    )

    source_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:*"
    write = _delivery_statement(statements, "s3:PutObject")
    assert _as_list(write["Resource"]) == [f"{bucket_arn}/AWSLogs/{ctx.account}/*"], (
        f"the write grant covers {write['Resource']!r}, expected only the account's AWSLogs/ prefix"
    )
    cond = write.get("Condition", {})
    equals = cond.get("StringEquals", {})
    assert equals.get("s3:x-amz-acl") == "bucket-owner-full-control", (
        f"the write grant's s3:x-amz-acl condition is {equals.get('s3:x-amz-acl')!r}"
    )
    assert _as_list(equals.get("aws:SourceAccount")) == [ctx.account], (
        f"the write grant's aws:SourceAccount condition is {equals.get('aws:SourceAccount')!r}, "
        f"expected only the caller's account"
    )
    assert _as_list(cond.get("ArnLike", {}).get("aws:SourceArn")) == [source_arn], (
        f"the write grant's aws:SourceArn condition is {cond.get('ArnLike')!r}, "
        f"expected the caller's logs ARNs in {ctx.region}"
    )

    acl_check = _delivery_statement(statements, "s3:GetBucketAcl")
    assert _as_list(acl_check["Resource"]) == [bucket_arn], (
        f"the ACL-check grant covers {acl_check['Resource']!r}, expected the bucket itself"
    )
    acl_cond = acl_check.get("Condition", {})
    assert _as_list(acl_cond.get("StringEquals", {}).get("aws:SourceAccount")) == [ctx.account], (
        f"the ACL-check grant's conditions are {acl_cond!r}, expected the caller's account"
    )
    assert _as_list(acl_cond.get("ArnLike", {}).get("aws:SourceArn")) == [source_arn], (
        f"the ACL-check grant's conditions are {acl_cond!r}, expected the caller's logs ARNs"
    )

    read = waf.get_logging_configuration(ResourceArn=acl_arn)["LoggingConfiguration"]
    assert read["LogDestinationConfigs"] == [bucket_arn], (
        f"GetLoggingConfiguration names {read['LogDestinationConfigs']!r}, expected the bucket"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
