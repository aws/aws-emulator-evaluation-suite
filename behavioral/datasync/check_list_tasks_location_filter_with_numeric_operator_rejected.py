"""list-tasks-location-filter-with-numeric-operator-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tasks-location-filter-with-numeric-operator-rejected"
GROUP = "tasks"
SERVICES = ["datasync"]


def _release(fn, *gone: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` draws; a success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, returning {answer!r}")


def _scratch_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-dsfilt-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_release(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _access_role(ctx, iam, partition: str, bucket_arn: str) -> str:
    name = ctx.unique_name("sim2real-dsfilt-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_release(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned {arn!r}, not the ARN of the role it named"
    )
    rights = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
         "Resource": bucket_arn},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject",
                                       "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
                                       "s3:GetObjectTagging", "s3:PutObjectTagging"],
         "Resource": f"{bucket_arn}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="scratch-access", PolicyDocument=json.dumps(rights))
    ctx.on_cleanup(_release(lambda: iam.delete_role_policy(RoleName=name, PolicyName="scratch-access"),
                            "NoSuchEntity"))
    return arn


def _s3_loc(ctx, ds, partition: str, bucket_arn: str, role_arn: str, prefix: str) -> str:
    """Retries only while the new role is still propagating to the location's access test."""
    wait = 2.0
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(S3BucketArn=bucket_arn, Subdirectory=prefix,
                                        S3Config={"BucketAccessRoleArn": role_arn},
                                        Tags=[{"Key": "sim2real", "Value": CHECK}])["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 20.0)
            continue
        ctx.on_cleanup(_release(lambda: ds.delete_location(LocationArn=arn), "InvalidRequestException"))
        assert re.fullmatch(rf"arn:{partition}:datasync:{re.escape(ctx.region)}:{ctx.account}:location/loc-[0-9a-z]{{17}}",
                            arn), f"CreateLocationS3 returned {arn!r}, not a location ARN"
        return arn
    raise AssertionError("CreateLocationS3 was never attempted")


def _filtered(ds, location: str, operator: str) -> list:
    found, token = [], None
    for _ in range(20):
        kwargs = {"Filters": [{"Name": "LocationId", "Values": [location], "Operator": operator}]}
        if token:
            kwargs["NextToken"] = token
        page = ds.list_tasks(**kwargs)
        found.extend(t["TaskArn"] for t in page["Tasks"])
        token = page.get("NextToken")
        if not token:
            break
    return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTasks refuses a LocationId filter with LessThan with InvalidRequestException and its
    filter-validation message, while the same filter with Equals lists the task on that location.

    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/query-resources.html
    """
    s3, iam, ds = ctx.client("s3"), ctx.client("iam"), ctx.client("datasync")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{_scratch_bucket(ctx, s3)}"
    role_arn = _access_role(ctx, iam, partition, bucket_arn)
    origin = _s3_loc(ctx, ds, partition, bucket_arn, role_arn, "/left/")
    target = _s3_loc(ctx, ds, partition, bucket_arn, role_arn, "/right/")
    assert origin != target, "two CreateLocationS3 calls returned the same location ARN"

    task = ds.create_task(SourceLocationArn=origin, DestinationLocationArn=target,
                          Name=ctx.unique_name("sim2real-dsfilt-"), Tags=[{"Key": "sim2real", "Value": CHECK}])["TaskArn"]
    ctx.on_cleanup(_release(lambda: ds.delete_task(TaskArn=task), "InvalidRequestException"))
    assert re.fullmatch(rf"arn:{partition}:datasync:{re.escape(ctx.region)}:{ctx.account}:task/task-[0-9a-f]{{17}}",
                        task), f"CreateTask returned {task!r}, not a task ARN"

    deadline = time.monotonic() + 60.0
    listed = _filtered(ds, target, "Equals")
    while task not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _filtered(ds, target, "Equals")
    assert listed == [task], f"an Equals LocationId filter listed {len(listed)} task(s), expected exactly this task"

    got = _refusal(lambda: ds.list_tasks(
        Filters=[{"Name": "LocationId", "Values": [target], "Operator": "LessThan"}]))
    unsupported = "Unsupported operator Unknown for the filter"
    expected = (
        "InvalidRequestException",
        "Filter validation failed for com.amazonaws.fmrs.commons.exception.FmrsFilterValidationException: "
        f"{unsupported}: {unsupported}",
    )
    assert got == expected, f"a LessThan LocationId filter drew {got!r}, expected {expected!r}"

    again = _filtered(ds, target, "Equals")
    assert again == [task], f"after the refused filter, Equals listed {len(again)} task(s), expected this task"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
