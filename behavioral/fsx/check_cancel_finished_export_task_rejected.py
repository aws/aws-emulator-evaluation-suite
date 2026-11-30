"""cancel-finished-export-task-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-finished-export-task-rejected"
GROUP = "data-repository-tasks"
SERVICES = ["fsx"]

_CIDR = "10.42.0.0/16"
_SUBNET_CIDR = "10.42.8.0/24"
_CAPACITY_GIB = 1200  # smallest SCRATCH_2 size
_AVAILABLE_TIMEOUT_S = 1500.0
_TASK_TIMEOUT_S = 600.0
_GONE_TIMEOUT_S = 1200.0
_NET_TEARDOWN_S = 600.0
_FIRST_POLL_S = 2.0
_MAX_POLL_S = 30.0
_ENDED = ("SUCCEEDED", "FAILED", "CANCELED")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _teardown(undo, *gone_codes):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _poll(ctx, read, done, limit_s, what):
    """Read until ``done(value)``, backing off from 2 s, bounded by ``limit_s`` and time left."""
    left = ctx.time_left()
    budget_s = min(limit_s, left - 30) if left is not None else limit_s
    deadline = time.monotonic() + budget_s
    pause = _FIRST_POLL_S
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, _MAX_POLL_S)


def _file_system_gone(fsx, fs_id):
    try:
        fsx.describe_file_systems(FileSystemIds=[fs_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "FileSystemNotFound":
            return True
        raise
    return False


def _delete_file_system(ctx, fsx, fs_id):
    """Delete the file system and wait until FSx no longer reports it."""
    _teardown(lambda: fsx.delete_file_system(FileSystemId=fs_id), "FileSystemNotFound")()
    _poll(ctx, lambda: _file_system_gone(fsx, fs_id), bool, _GONE_TIMEOUT_S,
          f"deletion of {fs_id}")


def _delete_in_vpc(ctx, call):
    """Retry a network delete, backing off, while released interfaces still hold it."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(_NET_TEARDOWN_S, left - 10) if left else _NET_TEARDOWN_S)
    pause = _FIRST_POLL_S
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation":
                raise
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"network delete still refused with {code!r} at its deadline")
        time.sleep(pause)
        pause = min(pause * 2, _MAX_POLL_S * 2)


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _task(fsx, task_id):
    return fsx.describe_data_repository_tasks(TaskIds=[task_id])["DataRepositoryTasks"][0]


def _start_export(ctx, fsx, fs_id, label):
    """Start an export task on the file system, register its cancel, and shape-check its id."""
    task_id = fsx.create_data_repository_task(
        Type="EXPORT_TO_REPOSITORY", FileSystemId=fs_id, Report={"Enabled": False}, Tags=label,
    )["DataRepositoryTask"]["TaskId"]
    ctx.on_cleanup(_teardown(lambda: fsx.cancel_data_repository_task(TaskId=task_id),
                             "DataRepositoryTaskEnded", "DataRepositoryTaskNotFound"))
    assert re.fullmatch(r"task-[0-9a-f]{17,}", task_id), (
        f"the task id {task_id!r} breaks task-<17+ hex>")
    return task_id


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An export task cancelled before it ends is accepted and ends CANCELED; one that has run to
    SUCCEEDED can no longer be cancelled: the cancel is refused with DataRepositoryTaskEnded, and
    the task keeps its SUCCEEDED lifecycle and end time.

    Reference: https://docs.aws.amazon.com/fsx/latest/APIReference/API_CancelDataRepositoryTask.html
    """
    fsx = ctx.client("fsx")
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    label = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-behav-fsxtask-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": label})

    vpc_id = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_in_vpc(ctx, lambda: ec2.delete_vpc(VpcId=vpc_id)))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-fsxtask-"), VpcId=vpc_id,
        Description="sim2real file system clients",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_in_vpc(ctx, lambda: ec2.delete_security_group(GroupId=sg_id)))
    # Lustre servers talk to each other on port 988 inside the file system's own group.
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 988, "ToPort": 988,
         "UserIdGroupPairs": [{"GroupId": sg_id}]}])
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reported no available availability zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_in_vpc(ctx, lambda: ec2.delete_subnet(SubnetId=subnet_id)))

    fs_id = fsx.create_file_system(
        FileSystemType="LUSTRE", StorageCapacity=_CAPACITY_GIB, SubnetIds=[subnet_id],
        SecurityGroupIds=[sg_id], Tags=label,
        LustreConfiguration={"DeploymentType": "SCRATCH_2", "ImportPath": f"s3://{bucket}",
                             "ExportPath": f"s3://{bucket}/exported"},
    )["FileSystem"]["FileSystemId"]
    ctx.on_cleanup(lambda: _delete_file_system(ctx, fsx, fs_id))
    assert re.fullmatch(r"fs-[0-9a-f]{8,}", fs_id), f"the file system id {fs_id!r} breaks fs-<hex>"

    fs = _poll(ctx, lambda: fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0],
               lambda f: f["Lifecycle"] in ("AVAILABLE", "FAILED", "MISCONFIGURED"),
               _AVAILABLE_TIMEOUT_S, f"a settled lifecycle for {fs_id}")
    assert fs["Lifecycle"] == "AVAILABLE", (
        f"the file system settled in {fs['Lifecycle']!r}, not AVAILABLE: {fs.get('FailureDetails')!r}")

    # Control: a task cancelled at once, before it can finish, is accepted and ends CANCELED.
    live_id = _start_export(ctx, fsx, fs_id, label)
    cancelled = fsx.cancel_data_repository_task(TaskId=live_id)
    assert cancelled["TaskId"] == live_id, "the cancel answered for another task id"
    assert cancelled["Lifecycle"] in ("CANCELING", "CANCELED"), (
        f"the accepted cancel reported lifecycle {cancelled['Lifecycle']!r}")
    stopped = _poll(ctx, lambda: _task(fsx, live_id), lambda t: t["Lifecycle"] in _ENDED,
                    _TASK_TIMEOUT_S, "an ended lifecycle for the cancelled task")
    assert stopped["Lifecycle"] == "CANCELED", (
        f"the cancelled task ended {stopped['Lifecycle']!r}, not CANCELED")

    task_id = _start_export(ctx, fsx, fs_id, label)

    done = _poll(ctx, lambda: _task(fsx, task_id), lambda t: t["Lifecycle"] in _ENDED,
                 _TASK_TIMEOUT_S, "an ended lifecycle for the export task")
    assert done["Lifecycle"] == "SUCCEEDED", (
        f"the export task ended {done['Lifecycle']!r}: {done.get('FailureDetails')!r}")
    assert done["Type"] == "EXPORT_TO_REPOSITORY" and done["FileSystemId"] == fs_id, (
        f"the task describes as type {done['Type']!r} on another file system: "
        f"{done['FileSystemId'] == fs_id!r}")
    assert done["Status"]["FailedCount"] == 0, (
        f"a succeeded task reported {done['Status']['FailedCount']!r} failed files")
    assert "EndTime" in done, f"a succeeded task carried no EndTime: {sorted(done)!r}"

    code, message = _refusal(lambda: fsx.cancel_data_repository_task(TaskId=task_id))
    assert code == "DataRepositoryTaskEnded", (
        f"cancelling a SUCCEEDED task was refused with {code!r} ({message!r}), "
        f"not DataRepositoryTaskEnded")
    expected = (f"Data repository task cannot be canceled if it is in the lifecycle state of "
                f"{done['Lifecycle']}.")
    assert message == expected, f"the refusal said {message!r}, expected {expected!r}"

    after = _task(fsx, task_id)
    assert after["Lifecycle"] == "SUCCEEDED", (
        f"after the refused cancel the task reads {after['Lifecycle']!r}, not SUCCEEDED")
    assert after["EndTime"] == done["EndTime"], (
        f"the refused cancel moved EndTime from {done['EndTime']!r} to {after['EndTime']!r}")

    _delete_file_system(ctx, fsx, fs_id)
    code, _ = _refusal(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id]))
    assert code == "FileSystemNotFound", f"the deleted file system read as {code!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
