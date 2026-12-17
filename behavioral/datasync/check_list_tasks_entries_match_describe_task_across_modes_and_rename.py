"""list-tasks-entries-match-describe-task-across-modes-and-rename."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tasks-entries-match-describe-task-across-modes-and-rename"
GROUP = "tasks"
SERVICES = ["datasync"]

_LISTED = ("TaskArn", "Name", "Status", "TaskMode")


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 45.0))


def _undo(fn, *gone: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-dslist-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, partition: str, bucket_arn: str) -> str:
    name = ctx.unique_name("sim2real-dslist-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned {arn!r}, not the ARN of the role it was asked to create"
    )
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
         "Resource": bucket_arn},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject",
                                       "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
                                       "s3:GetObjectTagging", "s3:PutObjectTagging"],
         "Resource": f"{bucket_arn}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="prefix-access", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="prefix-access"),
                         "NoSuchEntity"))
    return arn


def _location(ctx, ds, partition: str, bucket_arn: str, role_arn: str, prefix: str) -> str:
    """The location's access test runs as the new role, which IAM may not have propagated yet."""
    pause = 2.0
    for attempt in range(10):
        try:
            arn = ds.create_location_s3(S3BucketArn=bucket_arn, Subdirectory=prefix,
                                        S3Config={"BucketAccessRoleArn": role_arn},
                                        Tags=[{"Key": "sim2real", "Value": CHECK}])["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
            continue
        ctx.on_cleanup(_undo(lambda: ds.delete_location(LocationArn=arn), "InvalidRequestException"))
        shape = rf"arn:{partition}:datasync:{re.escape(ctx.region)}:{ctx.account}:location/loc-[0-9a-z]{{17}}"
        assert re.fullmatch(shape, arn), f"CreateLocationS3 returned {arn!r}, not a location ARN"
        return arn
    raise AssertionError("CreateLocationS3 was never attempted")


def _task(ctx, ds, src: str, dst: str, name: str, **extra) -> str:
    arn = ds.create_task(SourceLocationArn=src, DestinationLocationArn=dst, Name=name,
                         Tags=[{"Key": "sim2real", "Value": CHECK}], **extra)["TaskArn"]
    ctx.on_cleanup(_undo(lambda: ds.delete_task(TaskArn=arn), "InvalidRequestException"))
    return arn


def _until(read, ok, cap_s: float, what: str):
    deadline = time.monotonic() + cap_s
    value = read()
    while not ok(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {cap_s:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _listed_for(ds, dest_loc: str) -> tuple:
    """Every ListTasks entry filtered to ``dest_loc``, one entry per page, and the page count."""
    entries, pages, token = [], 0, None
    while True:
        kwargs = {"MaxResults": 1, "Filters": [{"Name": "LocationId", "Values": [dest_loc], "Operator": "Equals"}]}
        if token:
            kwargs["NextToken"] = token
        page = ds.list_tasks(**kwargs)
        pages += 1
        entries.extend(page["Tasks"])
        token = page.get("NextToken")
        if not token or pages >= 20:
            return entries, pages


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListTasks entry carries the same TaskArn, Name, Status and TaskMode that DescribeTask returns for
    a BASIC and an ENHANCED task, lists only tasks touching the filtered location, and follows a rename.
    """
    s3, iam, ds = ctx.client("s3"), ctx.client("iam"), ctx.client("datasync")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = _bucket(ctx, s3)
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    role_arn = _role(ctx, iam, partition, bucket_arn)
    source = _location(ctx, ds, partition, bucket_arn, role_arn, "/from/")
    target = _location(ctx, ds, partition, bucket_arn, role_arn, "/to/")
    elsewhere = _location(ctx, ds, partition, bucket_arn, role_arn, "/aside/")
    assert len({source, target, elsewhere}) == 3, "three CreateLocationS3 calls did not return three distinct ARNs"

    names = {mode: ctx.unique_name(f"sim2real-dslist-{mode.lower()}-") for mode in ("BASIC", "ENHANCED")}
    basic = _task(ctx, ds, source, target, names["BASIC"])
    enhanced = _task(ctx, ds, source, target, names["ENHANCED"], TaskMode="ENHANCED")
    decoy = _task(ctx, ds, source, elsewhere, ctx.unique_name("sim2real-dslist-decoy-"))
    task_shape = rf"arn:{partition}:datasync:{re.escape(ctx.region)}:{ctx.account}:task/task-[0-9a-f]{{17}}"
    for arn in (basic, enhanced, decoy):
        assert re.fullmatch(task_shape, arn), f"CreateTask returned {arn!r}, not a task ARN"

    described = {}
    for arn in (basic, enhanced):
        described[arn] = _until(lambda a=arn: ds.describe_task(TaskArn=a),
                                lambda d: d["Status"] != "CREATING", _budget(ctx, 120.0), "task leaving CREATING")
        assert described[arn]["Status"] == "AVAILABLE", (
            f"task settled at {described[arn]['Status']!r}: {described[arn].get('ErrorDetail')!r}"
        )
    assert described[basic]["TaskMode"] == "BASIC", (
        f"a task created without TaskMode describes {described[basic]['TaskMode']!r}, expected BASIC"
    )
    assert described[enhanced]["TaskMode"] == "ENHANCED", (
        f"the ENHANCED task describes TaskMode {described[enhanced]['TaskMode']!r}"
    )

    want = {arn: {k: described[arn][k] for k in _LISTED} for arn in (basic, enhanced)}
    entries, pages = _until(lambda: _listed_for(ds, target),
                            lambda got: {e["TaskArn"]: e for e in got[0]} == want,
                            _budget(ctx, 90.0), "ListTasks filtered to the destination matching DescribeTask")
    assert len(entries) == 2 and pages >= 2, (
        f"with MaxResults 1 the two tasks came back as {len(entries)} entries over {pages} page(s)"
    )
    assert decoy not in {e["TaskArn"] for e in entries}, "a task on another destination passed the LocationId filter"

    renamed = ctx.unique_name("sim2real-dslist-renamed-")
    ds.update_task(TaskArn=enhanced, Name=renamed)
    after = ds.describe_task(TaskArn=enhanced)
    assert after["Name"] == renamed, f"DescribeTask after UpdateTask names {after['Name']!r}, expected the new name"
    want[enhanced] = {k: after[k] for k in _LISTED}
    entries, _ = _until(lambda: _listed_for(ds, target),
                        lambda got: {e["TaskArn"]: e for e in got[0]} == want,
                        _budget(ctx, 90.0), "ListTasks reflecting the renamed task")
    listed = {e["TaskArn"]: e for e in entries}
    assert listed[enhanced]["Name"] == renamed and listed[basic]["Name"] == names["BASIC"], (
        f"after the rename ListTasks names {listed[enhanced]['Name']!r} and {listed[basic]['Name']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
