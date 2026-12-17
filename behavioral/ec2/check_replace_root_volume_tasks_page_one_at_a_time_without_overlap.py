"""replace-root-volume-tasks-page-one-at-a-time-without-overlap."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-root-volume-tasks-page-one-at-a-time-without-overlap"
GROUP = "replace-root-volume"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TASKS = 3


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 240.0))


def _until(read, done, what, budget_s):
    """Re-read until ``done(value)``; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _tagspec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _instance(ec2, iid):
    return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]


def _state(ec2, iid):
    try:
        return _instance(ec2, iid)["State"]["Name"]
    except ClientError as exc:
        # A just-launched instance may not be readable yet.
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-yet-listed"
        raise


def _shaped(value, prefix, what):
    """Asserts an id AWS minted carries its documented prefix and hex suffix."""
    assert isinstance(value, str) and re.fullmatch(prefix + r"-[0-9a-f]{8,17}", value), (
        f"{what} is not {prefix}- shaped (length {len(value) if isinstance(value, str) else None})"
    )
    return value


def _root_volume(inst):
    root = inst["RootDeviceName"]
    vol = next(m["Ebs"]["VolumeId"] for m in inst["BlockDeviceMappings"] if m["DeviceName"] == root)
    return _shaped(vol, "vol", "the root device's VolumeId")


def _terminate(ec2, iid, volumes):
    ec2.terminate_instances(InstanceIds=[iid])
    _until(lambda: _state(ec2, iid), lambda s: s == "terminated", "instance terminated", 600)
    # A root volume the instance no longer holds is not deleted with it.
    for vol in sorted(volumes):
        try:
            state = ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
                continue
            raise
        if state == "available":
            ec2.delete_volume(VolumeId=vol)


def _task_state(ec2, task_id):
    tasks = ec2.describe_replace_root_volume_tasks(ReplaceRootVolumeTaskIds=[task_id])
    if not tasks["ReplaceRootVolumeTasks"]:
        return "not-yet-listed"
    return tasks["ReplaceRootVolumeTasks"][0]["TaskState"]


def _paged(ec2, iid):
    pages = []
    token = None
    while True:
        kw = {"Filters": [{"Name": "instance-id", "Values": [iid]}], "MaxResults": 1}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_replace_root_volume_tasks(**kw)
        pages.append([t["ReplaceRootVolumeTaskId"] for t in page["ReplaceRootVolumeTasks"]])
        token = page.get("NextToken")
        if not token:
            return pages
        assert len(pages) <= 2 * _TASKS, f"paging did not end after {len(pages)} pages"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeReplaceRootVolumeTasks paged one task at a time returns pages whose concatenation is
    the unpaged list for the instance, each task once, every page within the page size.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-rrv-page-")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]

    vpc_id = ec2.create_vpc(CidrBlock="10.97.0.0/24",
                            TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc", "CreateVpc VpcId")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.97.0.0/26", AvailabilityZone=usable[0],
                                  TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet", "CreateSubnet SubnetId")

    volumes: set = set()
    iid = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_tagspec("instance", name) + _tagspec("volume", name),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, iid, volumes), "InvalidInstanceID.NotFound"))
    _shaped(iid, "i", "RunInstances InstanceId")
    _until(lambda: _state(ec2, iid), lambda s: s == "running",
           "instance running", _budget(ctx, 600))

    created = []
    for _ in range(_TASKS):
        volumes.add(_root_volume(_instance(ec2, iid)))
        task = ec2.create_replace_root_volume_task(
            InstanceId=iid, DeleteReplacedRootVolume=True,
            TagSpecifications=_tagspec("replace-root-volume-task", name),
        )["ReplaceRootVolumeTask"]
        created.append(_shaped(task["ReplaceRootVolumeTaskId"], "replacevol",
                               "CreateReplaceRootVolumeTask ReplaceRootVolumeTaskId"))
        _until(lambda tid=task["ReplaceRootVolumeTaskId"]: _task_state(ec2, tid),
               lambda s: s == "succeeded", "replacement succeeded", _budget(ctx, 600))
        _until(lambda: _state(ec2, iid), lambda s: s == "running",
               "instance running after the replacement", _budget(ctx, 300))
    volumes.add(_root_volume(_instance(ec2, iid)))
    assert len(set(created)) == _TASKS, f"{_TASKS} creates minted {len(set(created))} distinct task ids"

    unpaged = []
    token = None
    while True:
        kw = {"Filters": [{"Name": "instance-id", "Values": [iid]}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_replace_root_volume_tasks(**kw)
        unpaged.extend(t["ReplaceRootVolumeTaskId"] for t in page["ReplaceRootVolumeTasks"])
        token = page.get("NextToken")
        if not token:
            break
    assert sorted(unpaged) == sorted(created), (
        f"the unpaged list holds {len(unpaged)} task(s); "
        f"{len(set(unpaged) & set(created))} of the {_TASKS} created"
    )

    pages = _paged(ec2, iid)
    flat = [tid for page in pages for tid in page]
    assert all(len(page) <= 1 for page in pages), (
        f"a page exceeds MaxResults=1: sizes {[len(p) for p in pages]!r}"
    )
    assert len(flat) == len(set(flat)), f"a task appears on two pages: sizes {[len(p) for p in pages]!r}"
    assert sorted(flat) == sorted(unpaged), (
        f"the pages hold {len(flat)} task(s), the unpaged list {len(unpaged)}; "
        f"page sizes {[len(p) for p in pages]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
