"""create-trail-naming-an-absent-cloudwatch-logs-role-rejected-until-it-exists."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-trail-naming-an-absent-cloudwatch-logs-role-rejected-until-it-exists"
GROUP = "cloudwatch-logs-delivery"
SERVICES = ["cloudtrail"]

_ROLE_REFUSAL = "Access denied. Verify in IAM that the role has adequate trust relationships."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateTrail to be refused, but it returned {result!r}")


def _trail_readable(ct, name: str) -> bool:
    """Whether GetTrail returns the named trail; only TrailNotFoundException reads as absent."""
    try:
        ct.get_trail(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TrailNotFoundException":
            return False
        raise
    return True


def _empty_bucket(s3, bucket: str) -> None:
    """Remove every object CloudTrail wrote, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left in the log bucket: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _log_bucket(ctx, s3, trail_arn: str) -> str:
    """A bucket whose policy lets only the named trail check its ACL and write its logs."""
    bucket = ctx.unique_name("sim2real-ctcwl-").lower()
    kwargs = {"Bucket": bucket}
    # us-east-1 is S3's default Region and refuses an explicit LocationConstraint naming itself.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    only_this_trail = {"aws:SourceArn": trail_arn}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AclForTrail", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": only_this_trail}},
            {"Sid": "WritesForTrail", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {**only_this_trail,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))
    return bucket


def _create_role(ctx, iam, role: str, group_arn: str) -> str:
    """The delivery role CloudTrail assumes, allowed to write streams into one log group."""
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "cloudtrail.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="deliver-to-group",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                           "Resource": group_arn.removesuffix("*") + "log-stream:*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="deliver-to-group"),
        "NoSuchEntity"))
    return arn


def _create_once_role_resolves(ct, params: dict) -> dict:
    """CreateTrail, retried only while the newly created role is not yet visible to CloudTrail."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ct.create_trail(**params)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidCloudWatchLogsRoleArnException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _delete_trail(ct, name: str) -> None:
    """Delete the trail and read it back absent, so its role and group are released."""
    try:
        ct.delete_trail(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TrailNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            ct.get_trail(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "TrailNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"trail {name} still readable 60 s after DeleteTrail")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTrail refuses a CloudWatchLogsRoleArn naming a role absent from the caller's account and
    creates no trail; once that role exists, the identical request creates the trail with the pair.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_CreateTrail.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    name = ctx.unique_name("sim2real-ctcwl-")
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{name}"
    bucket = _log_bucket(ctx, s3, trail_arn)

    group = ctx.unique_name("/sim2real/ctcwl-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"

    role = ctx.unique_name("sim2real-ctcwl-")
    role_arn = f"arn:aws:iam::{ctx.account}:role/{role}"
    params = {"Name": name, "S3BucketName": bucket,
              "CloudWatchLogsLogGroupArn": group_arn, "CloudWatchLogsRoleArn": role_arn}

    # The role is the only missing piece: the bucket, its policy and the log group all exist.
    code, message = _refusal(lambda: ct.create_trail(**params))
    assert (code, message) == ("InvalidCloudWatchLogsRoleArnException", _ROLE_REFUSAL), (
        f"CreateTrail naming an absent role answered {(code, message)!r}"
    )
    assert not _trail_readable(ct, name), "the refused CreateTrail left a trail GetTrail returns"
    listed = ct.describe_trails(trailNameList=[name])["trailList"]
    assert listed == [], f"DescribeTrails lists {len(listed)} trail(s) after the refused create"

    created_role = _create_role(ctx, iam, role, group_arn)
    assert created_role == role_arn, "IAM returned a role ARN other than the one the request named"

    created = _create_once_role_resolves(ct, params)
    ctx.on_cleanup(lambda: _delete_trail(ct, name))
    assert created["TrailARN"] == trail_arn, f"CreateTrail returned TrailARN {created['TrailARN']!r}"
    assert (created.get("CloudWatchLogsRoleArn"), created.get("CloudWatchLogsLogGroupArn")) == (
        role_arn, group_arn
    ), "CreateTrail did not echo the role and log group it was given"
    stored = ct.get_trail(Name=name)["Trail"]
    assert (stored.get("CloudWatchLogsRoleArn"), stored.get("CloudWatchLogsLogGroupArn")) == (
        role_arn, group_arn
    ), "GetTrail does not report the role and log group the trail was created with"
    status = ct.get_trail_status(Name=name)
    assert status["IsLogging"] is False, f"a newly created trail reports IsLogging={status['IsLogging']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
