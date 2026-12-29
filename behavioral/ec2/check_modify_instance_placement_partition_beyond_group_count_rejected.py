"""modify-instance-placement-partition-beyond-group-count-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-instance-placement-partition-beyond-group-count-rejected"
GROUP = "placement"
SERVICES = ["ec2"]

_KIND = "t3.micro"
_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LABEL = "partition-beyond-count"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _labels(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": _LABEL},
                                            {"Key": "Name", "Value": name}]}]


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 240.0))


def _zone(ec2) -> str:
    """An available zone that offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_KIND]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_KIND!r}; offered in {sorted(offered)!r}"
    return zones[0]


def _instance(ec2, iid: str):
    """The described instance, or None while its id has not reached DescribeInstances."""
    try:
        found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0] if found else None


def _until(ctx, read, done, what: str, cap: float = 600.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    end = _deadline(ctx, cap)
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _state(inst) -> str:
    return inst["State"]["Name"] if inst else ""


def _terminate(ctx, ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    _until(ctx, lambda: _instance(ec2, iid), lambda i: i is None or _state(i) == "terminated",
           f"termination of {iid}", cap=600.0)


def _drop_group(ec2, name: str) -> None:
    """A group stays in use for a while after its last instance terminates; retry with backoff."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_placement_group(GroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidPlacementGroup.Unknown":
                return
            if code != "InvalidPlacementGroup.InUse" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stopped instance cannot move to partition 0 or 3 of a two-partition group and keeps its
    partition; the legal neighbour, partition 2, is accepted and DescribeInstances shows it there.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstancePlacement.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/placement-strategies.html
    """
    ec2 = ctx.client("ec2")
    strategies = ec2.describe_instance_types(InstanceTypes=[_KIND])["InstanceTypes"][0][
        "PlacementGroupInfo"]["SupportedStrategies"]
    assert "partition" in strategies, f"{_KIND!r} lists strategies {strategies!r}, not partition"
    zone = _zone(ec2)
    image = ctx.client("ssm").get_parameter(Name=_AL2023)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"the public image parameter gave {image!r}"

    name = ctx.unique_name("sim2real-partrange-")
    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.72.4.0/24", AvailabilityZone=zone,
        TagSpecifications=_labels("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))

    partitions = 2
    ec2.create_placement_group(GroupName=name, Strategy="partition", PartitionCount=partitions,
                               TagSpecifications=_labels("placement-group", name))
    ctx.on_cleanup(lambda n=name: _drop_group(ec2, n))

    launched = ec2.run_instances(
        ImageId=image, InstanceType=_KIND, MinCount=1, MaxCount=1, SubnetId=subnet,
        Placement={"GroupName": name, "PartitionNumber": 1},
        TagSpecifications=_labels("instance", name) + _labels("volume", name),
    )["Instances"]
    for inst in launched:
        ctx.on_cleanup(lambda i=inst["InstanceId"]: _terminate(ctx, ec2, i))
    assert len(launched) == 1, f"one instance was requested, RunInstances returned {len(launched)}"
    iid = launched[0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"RunInstances returned instance id {iid!r}"

    _until(ctx, lambda: _instance(ec2, iid), lambda i: _state(i) == "running",
           "the instance reaching running")
    ec2.stop_instances(InstanceIds=[iid])
    stopped = _until(ctx, lambda: _instance(ec2, iid), lambda i: _state(i) == "stopped",
                     "the instance reaching stopped")
    assert stopped["Placement"].get("PartitionNumber") == 1, (
        f"the instance was launched into partition 1 but sits in {stopped['Placement']!r}"
    )

    beyond = partitions + 1
    code, message = _refusal(lambda: ec2.modify_instance_placement(
        InstanceId=iid, GroupName=name, PartitionNumber=beyond))
    assert (code, message) == (
        "InvalidRequest",
        f"Invalid value '{beyond}' for partition-number, the value must be between 1 and {partitions}.",
    ), f"moving to partition {beyond} of a {partitions}-partition group gave {(code, message)!r}"
    code, message = _refusal(lambda: ec2.modify_instance_placement(
        InstanceId=iid, GroupName=name, PartitionNumber=0))
    assert (code, message) == (
        "InvalidRequest",
        f"Invalid value '0' for partition-number, the value must be between 1 and {partitions}.",
    ), f"moving to partition 0 gave {(code, message)!r}"
    kept = _instance(ec2, iid)["Placement"]
    assert kept.get("GroupName") == name and kept.get("PartitionNumber") == 1, (
        f"the refused move changed the placement to {kept!r}"
    )

    accepted = ec2.modify_instance_placement(InstanceId=iid, GroupName=name, PartitionNumber=partitions)
    assert accepted["Return"] is True, f"the move to partition {partitions} answered {accepted!r}"
    moved = _until(ctx, lambda: _instance(ec2, iid)["Placement"],
                   lambda p: p.get("PartitionNumber") == partitions,
                   f"DescribeInstances showing partition {partitions}", cap=120.0)
    assert moved.get("GroupName") == name, f"after the move the placement reads {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
