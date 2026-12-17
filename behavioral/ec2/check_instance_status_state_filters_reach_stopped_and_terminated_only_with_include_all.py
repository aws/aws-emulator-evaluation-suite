"""instance-status-state-filters-reach-stopped-and-terminated-only-with-include-all."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-status-state-filters-reach-stopped-and-terminated-only-with-include-all"
GROUP = "instance-status"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_VPC_CIDR = "10.71.0.0/16"
_SUBNET_CIDR = "10.71.4.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(name: str) -> list:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]


def _state_of(ec2, instance_id: str):
    """The instance's state name, or None while the new id is not yet visible."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    found = [i for r in reservations for i in r["Instances"] if i["InstanceId"] == instance_id]
    return found[0]["State"]["Name"] if found else None


def _until_state(ec2, instance_id: str, want: str, budget_s: float = 600.0) -> None:
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = _state_of(ec2, instance_id)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance never reached {want!r} in {budget_s}s; last {seen!r}")
        time.sleep(2)


def _terminate_and_wait(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_state(ec2, instance_id, "terminated")


def _delete_subnet(ec2, subnet_id: str, budget_s: float = 300.0) -> None:
    """Wait until no network interface is left in the subnet, then delete it once."""
    deadline = time.monotonic() + budget_s
    while True:
        left = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"]
        if not left:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(left)} network interface(s) still in the subnet after {budget_s}s")
        time.sleep(2)


def _statuses(ec2, instance_id: str, **kwargs) -> list:
    """Every status record DescribeInstanceStatus returns for this one instance."""
    pages = ec2.get_paginator("describe_instance_status").paginate(InstanceIds=[instance_id], **kwargs)
    return [s for page in pages for s in page["InstanceStatuses"] if s["InstanceId"] == instance_id]


def _until_statuses(ec2, instance_id: str, want_len: int, budget_s: float = 120.0, **kwargs) -> list:
    """Poll a status read until it holds ``want_len`` records for the instance."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _statuses(ec2, instance_id, **kwargs)
        if len(got) == want_len:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"DescribeInstanceStatus({kwargs!r}) held {len(got)} record(s) after {budget_s}s, "
                f"expected {want_len}: {got!r}"
            )
        time.sleep(2)


def _by(name: str, value: str) -> list:
    return [{"Name": name, "Values": [value]}]


def _launch(ctx, ec2, name: str) -> str:
    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": _labels(name)}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned {vpc_id!r}, not a VPC id"

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _labels(name)}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ec2, subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet returned {subnet_id!r}, not a subnet id"

    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} resolved to {image!r}, not an image id"
    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": _labels(name)},
            {"ResourceType": "volume", "Tags": _labels(name)},
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate_and_wait(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned {instance_id!r}, not an instance id"
    _until_state(ec2, instance_id, "running")
    return instance_id


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The state-code and state-name filters of DescribeInstanceStatus reach a stopped, then a
    terminated, instance only with IncludeAllInstances, reporting its state and not-applicable checks.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstanceStatus.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-istf-")
    instance_id = _launch(ctx, ec2, name)

    running = _until_statuses(ec2, instance_id, 1, IncludeAllInstances=True,
                              Filters=_by("instance-state-code", "16"))
    assert running[0]["InstanceState"] == {"Code": 16, "Name": "running"}, (
        f"state code 16 selected a record whose state is {running[0]['InstanceState']!r}"
    )
    shown = _until_statuses(ec2, instance_id, 1)
    assert shown[0]["InstanceState"] == {"Code": 16, "Name": "running"}, (
        f"a default read of the running instance returned state {shown[0]['InstanceState']!r}"
    )
    running_by_name = _statuses(ec2, instance_id, Filters=_by("instance-state-name", "running"))
    assert [s["InstanceState"]["Code"] for s in running_by_name] == [16], (
        f"a running-state filter without IncludeAllInstances must return the running instance, "
        f"got {running_by_name!r}"
    )

    ec2.stop_instances(InstanceIds=[instance_id])
    _until_state(ec2, instance_id, "stopped")

    hidden = _until_statuses(ec2, instance_id, 0)
    assert hidden == [], f"a default read must omit a stopped instance, got {hidden!r}"
    filtered_only = _statuses(ec2, instance_id, Filters=_by("instance-state-name", "stopped"))
    assert filtered_only == [], (
        f"a stopped-state filter without IncludeAllInstances must still return nothing, "
        f"got {filtered_only!r}"
    )

    stopped = _until_statuses(ec2, instance_id, 1, IncludeAllInstances=True,
                              Filters=_by("instance-state-code", "80"))
    assert stopped[0]["InstanceState"] == {"Code": 80, "Name": "stopped"}, (
        f"state code 80 selected a record whose state is {stopped[0]['InstanceState']!r}"
    )
    checks = (stopped[0]["InstanceStatus"]["Status"], stopped[0]["SystemStatus"]["Status"])
    assert checks == ("not-applicable", "not-applicable"), (
        f"a stopped instance's (instance, system) status checks were {checks!r}"
    )
    by_name = _statuses(ec2, instance_id, IncludeAllInstances=True,
                        Filters=_by("instance-state-name", "stopped"))
    assert [s["InstanceState"]["Code"] for s in by_name] == [80], (
        f"the stopped state name must select the same record as code 80, got {by_name!r}"
    )
    as_running = _statuses(ec2, instance_id, IncludeAllInstances=True,
                           Filters=_by("instance-state-name", "running"))
    assert as_running == [], f"a running-state filter selected the stopped instance: {as_running!r}"

    _terminate_and_wait(ec2, instance_id)
    gone_default = _until_statuses(ec2, instance_id, 0)
    assert gone_default == [], f"a default read must omit a terminated instance, got {gone_default!r}"
    terminated = _until_statuses(ec2, instance_id, 1, IncludeAllInstances=True,
                                 Filters=_by("instance-state-name", "terminated"))
    assert terminated[0]["InstanceState"] == {"Code": 48, "Name": "terminated"}, (
        f"the terminated state name selected a record whose state is "
        f"{terminated[0]['InstanceState']!r}"
    )
    by_code = _statuses(ec2, instance_id, IncludeAllInstances=True,
                        Filters=_by("instance-state-code", "48"))
    assert [s["InstanceState"]["Name"] for s in by_code] == ["terminated"], (
        f"state code 48 must select the same terminated record, got {by_code!r}"
    )
    as_stopped = _statuses(ec2, instance_id, IncludeAllInstances=True,
                           Filters=_by("instance-state-code", "80"))
    assert as_stopped == [], f"state code 80 still selected the terminated instance: {as_stopped!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
