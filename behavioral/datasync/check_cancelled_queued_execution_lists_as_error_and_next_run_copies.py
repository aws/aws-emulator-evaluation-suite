"""cancelled-queued-execution-lists-as-error-and-next-run-copies."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "cancelled-queued-execution-lists-as-error-and-next-run-copies"
GROUP = "task-queue"
SERVICES = ["datasync"]

# One S3-to-S3 execution launches, prepares, transfers and verifies within this.
_EXECUTION_BUDGET_S = 600.0
_PAYLOAD = {"north.csv": b"lat,lon\n1,2\n" * 40, "south.csv": b"lat,lon\n3,4\n" * 25}
_FINISHED = ("SUCCESS", "ERROR")


def _shaped(pattern: str, value: str, what: str) -> str:
    """Return ``value`` once it matches the whole ``pattern``; anything else fails the check."""
    assert re.fullmatch(pattern, value), f"{what} {value!r} is not shaped like {pattern!r}"
    return value


def _make_bucket(ctx, s3, label: str) -> str:
    name = ctx.unique_name(f"sim2real-dsq-{label}-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=name: _wipe_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _wipe_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=name, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=name)


def _transfer_role(ctx, iam, buckets: list) -> str:
    """A role DataSync assumes, scoped to the check's own buckets."""
    name = ctx.unique_name("sim2real-dsq-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=name: _drop_role(iam, r))
    arns = [f"arn:aws:s3:::{b}" for b in buckets] + [f"arn:aws:s3:::{b}/*" for b in buckets]
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetBucketLocation",
                    "s3:ListBucket",
                    "s3:ListBucketMultipartUploads",
                    "s3:GetObject",
                    "s3:GetObjectTagging",
                    "s3:PutObject",
                    "s3:PutObjectTagging",
                    "s3:DeleteObject",
                    "s3:AbortMultipartUpload",
                ],
                "Resource": arns,
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="transfer-buckets", PolicyDocument=json.dumps(access))
    return arn


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _bucket_location(ctx, ds, bucket: str, role_arn: str) -> str:
    """CreateLocationS3 tests the role, so a fresh role is retried until IAM has propagated it."""
    pause = 2.0
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
            continue
        ctx.on_cleanup(lambda a=arn: ds.delete_location(LocationArn=a))
        return _shaped(rf"arn:aws:datasync:{ctx.region}:{ctx.account}:location/loc-[0-9a-f]+", arn, "LocationArn")
    raise AssertionError(f"no S3 location could be created for {bucket!r}")


def _settled(ctx, ds, execution_arn: str) -> dict:
    """Poll DescribeTaskExecution until the execution is SUCCESS or ERROR."""
    left = ctx.time_left()
    limit = _EXECUTION_BUDGET_S if left is None else min(_EXECUTION_BUDGET_S, max(left - 30.0, 10.0))
    end = time.monotonic() + limit
    pause = 2.0
    while True:
        seen = ds.describe_task_execution(TaskExecutionArn=execution_arn)
        if seen["Status"] in _FINISHED:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"execution still {seen['Status']!r} after {limit:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _start(ctx, ds, task_arn: str, **options) -> str:
    arn = ds.start_task_execution(TaskArn=task_arn, **options)["TaskExecutionArn"]
    ctx.on_cleanup(lambda e=arn: _end_execution(ctx, ds, e))
    return _shaped(re.escape(task_arn) + r"/execution/exec-[0-9a-f]+", arn, "TaskExecutionArn")


def _end_execution(ctx, ds, execution_arn: str) -> None:
    """Stop an execution the body left running and wait for it to finish before its task goes."""
    if ds.describe_task_execution(TaskExecutionArn=execution_arn)["Status"] not in _FINISHED:
        ds.cancel_task_execution(TaskExecutionArn=execution_arn)
    _settled(ctx, ds, execution_arn)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queued execution cancelled before it runs ends ERROR in DescribeTaskExecution and
    ListTaskExecutions with no phase started and nothing copied, and the next execution copies it.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")

    origin = _make_bucket(ctx, s3, "from")
    target = _make_bucket(ctx, s3, "to")
    for key, body in _PAYLOAD.items():
        s3.put_object(Bucket=origin, Key=key, Body=body)
    role_arn = _transfer_role(ctx, iam, [origin, target])
    from_loc = _bucket_location(ctx, ds, origin, role_arn)
    to_loc = _bucket_location(ctx, ds, target, role_arn)
    task_arn = ds.create_task(
        SourceLocationArn=from_loc,
        DestinationLocationArn=to_loc,
        Name=ctx.unique_name("sim2real-dsq-task-"),
        Options={"LogLevel": "OFF"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TaskArn"]
    ctx.on_cleanup(lambda t=task_arn: ds.delete_task(TaskArn=t))
    _shaped(rf"arn:aws:datasync:{ctx.region}:{ctx.account}:task/task-[0-9a-f]+", task_arn, "TaskArn")

    north = [{"FilterType": "SIMPLE_PATTERN", "Value": "/north*"}]
    south = [{"FilterType": "SIMPLE_PATTERN", "Value": "/south*"}]
    running_arn = _start(ctx, ds, task_arn, Includes=north)
    # Started while the first runs, it waits in the task's queue until the first ends.
    waiting_arn = _start(ctx, ds, task_arn, Includes=south)
    assert waiting_arn != running_arn, "the queued execution was given the running execution's ARN"
    ds.cancel_task_execution(TaskExecutionArn=waiting_arn)

    ran = _settled(ctx, ds, running_arn)
    assert ran["Status"] == "SUCCESS", f"the running execution ended {ran['Status']!r}: {ran.get('Result')!r}"
    stopped = _settled(ctx, ds, waiting_arn)
    assert stopped["Status"] == "ERROR", f"the cancelled execution ended {stopped['Status']!r}"
    outcome = stopped["Result"]
    reason = (outcome["ErrorCode"], outcome["ErrorDetail"])
    assert reason == ("SyncCancelled", "This task execution was cancelled"), (
        f"the cancelled execution reports {outcome!r}"
    )
    phases = (outcome["PrepareStatus"], outcome["TransferStatus"], outcome["VerifyStatus"])
    assert phases == ("PENDING", "PENDING", "PENDING"), f"a phase of the cancelled execution moved: {phases!r}"
    assert stopped["FilesTransferred"] == 0, f"the cancelled execution moved {stopped['FilesTransferred']!r} files"
    assert stopped["Includes"] == south, f"the cancelled execution lost its filter: {stopped.get('Includes')!r}"

    listed = {}
    for page in ds.get_paginator("list_task_executions").paginate(TaskArn=task_arn):
        for row in page["TaskExecutions"]:
            listed[row["TaskExecutionArn"]] = row["Status"]
    assert listed == {running_arn: "SUCCESS", waiting_arn: "ERROR"}, (
        f"ListTaskExecutions reports {sorted(listed.values())!r} for the task's two executions"
    )

    def _landed() -> dict:
        sizes = {}
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=target):
            for item in page.get("Contents", []):
                sizes[item["Key"]] = item["Size"]
        return sizes

    first = _landed()
    assert first == {"north.csv": len(_PAYLOAD["north.csv"])}, (
        f"after the cancel the destination holds {first!r}, expected only north.csv"
    )

    rerun_arn = _start(ctx, ds, task_arn, Includes=south)
    assert rerun_arn not in (running_arn, waiting_arn), "the repeat execution reused an earlier execution's ARN"
    rerun = _settled(ctx, ds, rerun_arn)
    assert rerun["Status"] == "SUCCESS", f"the repeat execution ended {rerun['Status']!r}: {rerun.get('Result')!r}"
    assert rerun["FilesTransferred"] == 1, f"the repeat execution moved {rerun['FilesTransferred']!r} files"
    final = _landed()
    expected = {key: len(body) for key, body in _PAYLOAD.items()}
    assert final == expected, f"after the repeat the destination holds {final!r}, expected {expected!r}"
    task_state = ds.describe_task(TaskArn=task_arn)["Status"]
    assert task_state == "AVAILABLE", f"the task settled at {task_state!r} after its executions"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
