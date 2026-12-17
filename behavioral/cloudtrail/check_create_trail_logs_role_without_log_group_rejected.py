"""create-trail-logs-role-without-log-group-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-trail-logs-role-without-log-group-rejected"
GROUP = "cloudwatch-logs-delivery"
SERVICES = ["cloudtrail"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, on_success):
    """(Error.Code, Error.Message) of the refused call; a success is cleaned up and raised."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success()
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delivery_bucket(ctx, s3, partition: str, bucket: str, trail: str) -> None:
    """A bucket whose policy lets CloudTrail deliver for one named trail of this account."""
    params = {"Bucket": bucket}
    # S3 refuses a LocationConstraint that names us-east-1.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    source = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailReadsAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:{partition}:s3:::{bucket}",
                "Condition": {"StringEquals": {"aws:SourceArn": source}},
            },
            {
                "Sid": "TrailWritesLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "aws:SourceArn": source,
                    }
                },
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A trail given a CloudWatch Logs role but no log group is refused and not stored; the same
    request that also names the log group creates the trail with both values recorded.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    trail = ctx.unique_name("sim2real-ctrole-")
    bucket = ctx.unique_name("sim2real-ctrole-").lower()
    role = ctx.unique_name("sim2real-ctrole-")
    group = ctx.unique_name("/sim2real/ctrole-")

    _delivery_bucket(ctx, s3, partition, bucket, trail)

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    described = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    group_arn = next(g["arn"] for g in described if g["logGroupName"] == group)
    assert group_arn == f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}:*", group_arn

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    created_role = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = created_role["Arn"]
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", role_arn
    write_logs = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": group_arn,
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="deliver", PolicyDocument=json.dumps(write_logs))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="deliver"), "NoSuchEntity"))

    def _delete_trail():
        ct.delete_trail(Name=trail)

    # The role is new, so CloudTrail may not resolve it at once; only that answer is waited through.
    for attempt in range(10):
        code, message = _refusal(
            lambda: ct.create_trail(Name=trail, S3BucketName=bucket, CloudWatchLogsRoleArn=role_arn),
            lambda: ctx.on_cleanup(_teardown(_delete_trail, "TrailNotFoundException")),
        )
        if code != "InvalidCloudWatchLogsRoleArnException":
            break
        time.sleep(min(2 ** attempt, 15))
    assert (code, message) == (
        "InvalidCloudWatchLogsLogGroupArnException",
        "You must specify a log group and a role ARN.",
    ), (code, message)

    absent_code, absent_message = _refusal(lambda: ct.get_trail(Name=trail), lambda: None)
    assert (absent_code, absent_message) == (
        "TrailNotFoundException",
        f"Unknown trail: {trail} for the user: {ctx.account}",
    ), (
        f"the refused trail must not exist; GetTrail answered {(absent_code, absent_message)!r}"
    )

    created = None
    for attempt in range(10):
        try:
            created = ct.create_trail(
                Name=trail,
                S3BucketName=bucket,
                CloudWatchLogsRoleArn=role_arn,
                CloudWatchLogsLogGroupArn=group_arn,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidCloudWatchLogsRoleArnException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(_delete_trail, "TrailNotFoundException"))
    trail_arn = created["TrailARN"]
    assert trail_arn == f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}", trail_arn

    stored = ct.get_trail(Name=trail)["Trail"]
    assert stored["TrailARN"] == trail_arn, stored["TrailARN"]
    assert stored.get("CloudWatchLogsLogGroupArn") == group_arn, (
        f"stored log group {stored.get('CloudWatchLogsLogGroupArn')!r}, sent {group_arn!r}"
    )
    assert stored.get("CloudWatchLogsRoleArn") == role_arn, (
        f"stored role {stored.get('CloudWatchLogsRoleArn')!r}, sent {role_arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
