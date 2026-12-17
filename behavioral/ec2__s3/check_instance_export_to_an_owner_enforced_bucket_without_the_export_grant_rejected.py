"""instance-export-to-an-owner-enforced-bucket-without-the-export-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-export-to-an-owner-enforced-bucket-without-the-export-grant-rejected"
GROUP = "vm-export"
SERVICES = ["ec2", "s3"]

# The VM Import/Export canonical grantee for the Region; every Region outside this table uses
# the default value (VM Import/Export guide, prerequisites for exporting an instance).
_EXPORT_GRANTEE_BY_REGION = {
    "af-south-1": "3f7744aeebaf91dd60ab135eb1cf908700c8d2bc9133e61261e6c582be6e33ee",
    "ap-east-1": "97ee7ab57cc9b5034f31e107741a968e595c0d7a19ec23330eae8d045a46edfb",
    "ap-south-2": "77ab5ec9eac9ade710b7defed37fe0640f93c5eb76ea65a64da49930965f18ca",
    "ap-southeast-3": "de34aaa6b2875fa3d5086459cb4e03147cf1a9f7d03d82f02bedb991ff3d1df5",
    "ap-southeast-4": "8b8ea36ab97c280aa8558c57a380353ac7712f01f82c21598afbb17e188b9ad5",
    "ap-northeast-3": "40f22ffd22d6db3b71544ed6cd00c8952d8b0a63a87d58d5b074ec60397db8c9",
    "ca-west-1": "78e12f8d798f89502177975c4ccdac686c583765cea2bf06e9b34224e2953c83",
    "eu-south-1": "04636d9a349e458b0c1cbf1421858b9788b4ec28b066148d4907bb15c52b5b9c",
    "eu-south-2": "6e81c4c52a37a7f59e103625162ed97bcd0e646593adb107d21310d093151518",
    "eu-central-2": "5d9fcea77b2fb3df05fc15c893f212ae1d02adb4b24c13e18586db728a48da67",
    "il-central-1": "328a78de7561501444823ebeb59152eca7cb58fee2fe2e4223c2cdd9f93ae931",
    "me-south-1": "aa763f2cf70006650562c62a09433f04353db3cba6ba6aeb3550fdc8065d3d9f",
    "me-central-1": "7d3018832562b7b6c126f5832211fae90bd3eee3ed3afde192d990690267e475",
}
_EXPORT_GRANTEE_DEFAULT = "c4d8eabf8db69dbe46bfe0e517100c554f01200b104d59cd408e777ba442a322"

# Ubuntu is on the export-supported guest list; Amazon Linux is not.
_UBUNTU_PARAM = "/aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/ami-id"
_INSTANCE_TYPE = "t3.micro"
# Codes CreateInstanceExportTask answers while a fresh instance is still coming up.
_NOT_READY = ("NotExportable", "IncorrectInstanceState", "IncorrectState")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return _go


def _until(read, done, what: str, cap_s: float, ctx, step_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    left = ctx.time_left()
    left = cap_s if left is None else max(10.0, min(cap_s, left - 120.0))
    stop = time.monotonic() + left
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what}: not reached in {left:.0f}s, last read {value!r}")
        time.sleep(step_s)


def _tags(ctx, kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-vmx-")},
        {"Key": "sim2real", "Value": CHECK},
    ]}]


def _network(ctx, ec2) -> str:
    """A tagged VPC and one subnet in a zone that offers the instance type; returns the subnet."""
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tags(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc gave {vpc!r}"
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=_tags(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet gave {subnet!r}"
    return subnet


def _instance_state(ec2, instance_id: str):
    """The instance's state name, or None while a new id is not yet visible to reads."""
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0]["State"]["Name"]


def _terminate(ctx, ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(lambda: _instance_state(ec2, instance_id),
           lambda s: s == "terminated", f"instance {instance_id} terminated", 400.0, ctx, 5.0)


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object and unfinished upload an export may have begun, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"DeleteObjects left {errors[:3]!r} in {bucket}")
        for up in s3.list_multipart_uploads(Bucket=bucket).get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _task_state(ec2, task_id: str) -> str:
    return ec2.describe_export_tasks(ExportTaskIds=[task_id])["ExportTasks"][0]["State"]


def _cancel_and_settle(ctx, ec2, task_id: str) -> None:
    """Cancel the export and wait for a terminal state, re-sending the cancel while it reads active.

    A cancel sent moments after the create can leave the task active, so it is repeated, bounded.
    """
    left = ctx.time_left()
    left = 500.0 if left is None else max(60.0, min(500.0, left - 60.0))
    stop = time.monotonic() + left
    sent_at = None
    sends = 0
    while True:
        state = _task_state(ec2, task_id)
        if state in ("cancelled", "deleted", "completed"):
            return
        if state == "active" and sends < 10 and (
                sent_at is None or time.monotonic() - sent_at > 30.0):
            try:
                ec2.cancel_export_task(ExportTaskId=task_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidExportTaskID.NotFound":
                    raise
            sent_at = time.monotonic()
            sends += 1
        if time.monotonic() >= stop:
            raise AssertionError(f"export task {task_id} still {state!r} after {left:.0f}s")
        time.sleep(2.0)


def _export(ec2, instance_id: str, bucket: str, ctx, also_wait=()):
    """CreateInstanceExportTask, retried only through not-ready codes (and ``also_wait``)."""
    deadline = time.monotonic() + 300.0
    while True:
        try:
            return ec2.create_instance_export_task(
                InstanceId=instance_id, TargetEnvironment="vmware",
                ExportToS3Task={"DiskImageFormat": "VMDK", "ContainerFormat": "ova",
                                "S3Bucket": bucket, "S3Prefix": "vm/"},
                TagSpecifications=_tags(ctx, "export-instance-task"))
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if (code in _NOT_READY or code in also_wait) and time.monotonic() < deadline:
                time.sleep(5.0)  # poll-interval: an instance reports export-ready only after boot
                continue
            raise


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _tasks_for(ec2, instance_id: str) -> list:
    return [t["ExportTaskId"] for t in ec2.describe_export_tasks()["ExportTasks"]
            if t.get("InstanceExportDetails", {}).get("InstanceId") == instance_id]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance export to an owner-enforced bucket is refused until a bucket policy grants the
    Region's VM Export canonical user GetBucketAcl and PutObject; then the identical call starts a task.

    Reference: https://docs.aws.amazon.com/vm-import/latest/userguide/vmexport-prerequisites.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    grantee = _EXPORT_GRANTEE_BY_REGION.get(ctx.region, _EXPORT_GRANTEE_DEFAULT)

    subnet = _network(ctx, ec2)
    ami = ctx.client("ssm").get_parameter(Name=_UBUNTU_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"Ubuntu image parameter holds {ami!r}"

    bucket = ctx.unique_name("sim2real-xsvc-vmx-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=_tags(ctx, "instance"))["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned {instance_id!r}"

    # A new bucket defaults to bucket owner enforced: ACLs are disabled.
    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert [r["ObjectOwnership"] for r in rules] == ["BucketOwnerEnforced"], (
        f"a new bucket's ownership rules are {rules!r}, expected only BucketOwnerEnforced"
    )

    _until(lambda: _instance_state(ec2, instance_id), lambda s: s == "running",
           f"instance {instance_id} running", 300.0, ctx)

    def _export_expecting_refusal():
        got = _export(ec2, instance_id, bucket, ctx)
        tid = got["ExportTask"]["ExportTaskId"]
        ctx.on_cleanup(lambda: _cancel_and_settle(ctx, ec2, tid))
        return got

    refused = _refusal(_export_expecting_refusal)
    want = ("AuthFailure",
            "Bucket must be owned by the same S3 account and READ_ACL and WRITE permissions are "
            "required on the destination bucket. Please refer to the API documentation for details.")
    assert refused == want, f"export to a bucket without the grant answered {refused!r}, want {want!r}"
    assert _tasks_for(ec2, instance_id) == [], "the refused export still left an export task"

    # Restore: the documented bucket-policy grant, with ownership still bucket owner enforced.
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "VmExportWrite", "Effect": "Allow",
                       "Principal": {"CanonicalUser": grantee},
                       "Action": ["s3:GetBucketAcl", "s3:PutObject"],
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }))

    # A new bucket policy can take a moment to be honoured, so the refusal is waited through here.
    task = _export(ec2, instance_id, bucket, ctx, also_wait=("AuthFailure",))["ExportTask"]
    task_id = task["ExportTaskId"]
    ctx.on_cleanup(lambda: _cancel_and_settle(ctx, ec2, task_id))
    assert re.fullmatch(r"export-i-[0-9a-z]{8,24}", task_id), f"ExportTaskId is {task_id!r}"
    assert task["InstanceExportDetails"]["InstanceId"] == instance_id, (
        f"the export task names instance {task['InstanceExportDetails']!r}"
    )
    assert task["ExportToS3Task"]["S3Bucket"] == bucket, (
        f"the export task writes to {task['ExportToS3Task']!r}, expected bucket {bucket}"
    )
    listed = _tasks_for(ec2, instance_id)
    assert listed == [task_id], f"DescribeExportTasks lists {listed!r} for the instance"

    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert [r["ObjectOwnership"] for r in rules] == ["BucketOwnerEnforced"], (
        f"the accepting bucket's ownership rules are {rules!r}, expected BucketOwnerEnforced"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
