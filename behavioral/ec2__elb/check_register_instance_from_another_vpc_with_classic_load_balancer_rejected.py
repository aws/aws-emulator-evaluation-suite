"""register-instance-from-another-vpc-with-classic-load-balancer-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-instance-from-another-vpc-with-classic-load-balancer-rejected"
GROUP = "instance-registration-network"
SERVICES = ["ec2", "elb"]

_SIZE = "t3.micro"
_HOME = ("10.88.0.0/16", "10.88.30.0/24")
_AWAY = ("10.89.0.0/16", "10.89.30.0/24")


def _labels(kind: str, label: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}


def _undo(fn, *gone_codes: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's own not-found codes."""

    def _go() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


def _wait_for(read, ok, budget_s: float, what: str):
    """Re-read until ``ok`` holds; raise with the last value once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"waited {budget_s:.0f}s for {what}; last read {value!r}")
        time.sleep(2)


def _image(ec2) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-minimal-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "no available Amazon-owned Amazon Linux 2023 minimal x86_64 image"
    return sorted(found, key=lambda i: i["CreationDate"])[-1]["ImageId"]


def _zone(ec2) -> str:
    offering = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_SIZE]}]
        )["InstanceTypeOfferings"]
    }
    live = [
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])[
            "AvailabilityZones"
        ]
    ]
    both = sorted(set(live) & offering)
    assert both, f"none of the available zones {sorted(live)!r} offers {_SIZE}"
    return both[0]


def _network(ctx, ec2, label: str, cidrs: tuple[str, str], zone: str) -> tuple[str, str, str]:
    """A VPC with one subnet and one security group, each torn down in cleanup."""
    vpc_id = ec2.create_vpc(CidrBlock=cidrs[0], TagSpecifications=[_labels("vpc", label)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"VPC id of length {len(vpc_id)} has no vpc- form"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=cidrs[1], AvailabilityZone=zone, TagSpecifications=[_labels("subnet", label)]
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{17}", subnet_id), f"subnet id of length {len(subnet_id)} has no subnet- form"
    group_id = ec2.create_security_group(
        GroupName=label, Description="sim2real registration network group", VpcId=vpc_id,
        TagSpecifications=[_labels("security-group", label)],
    )["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{17}", group_id), f"group id of length {len(group_id)} has no sg- form"
    return vpc_id, subnet_id, group_id


def _launch(ctx, ec2, image: str, subnet_id: str, group_id: str, label: str) -> str:
    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_SIZE, MinCount=1, MaxCount=1, SubnetId=subnet_id, SecurityGroupIds=[group_id],
        TagSpecifications=[_labels("instance", label), _labels("volume", label)],
    )["Instances"][0]["InstanceId"]

    def _end() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    ctx.on_cleanup(_undo(_end, "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id of length {len(instance_id)} has no i- form"
    return instance_id


def _lb_interfaces(ec2, vpc_id: str, name: str) -> list[str]:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "description", "Values": [f"ELB {name}"]}]
    )
    return sorted(e["NetworkInterfaceId"] for p in pages for e in p["NetworkInterfaces"])


def _registered(elb, name: str) -> list[str]:
    lbs = elb.describe_load_balancers(LoadBalancerNames=[name])["LoadBalancerDescriptions"]
    return sorted(i["InstanceId"] for i in lbs[0]["Instances"])


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Classic Load Balancer in one VPC refuses to register an instance running in another VPC,
    while an instance in its own VPC registers; only that one is listed afterwards.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-backend-instances.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    name = ctx.unique_name("sim2real-xsvc-xvpc")[:32]

    image = _image(ec2)
    zone = _zone(ec2)
    home_vpc, home_subnet, home_group = _network(ctx, ec2, f"{name}-home", _HOME, zone)
    away_vpc, away_subnet, away_group = _network(ctx, ec2, f"{name}-away", _AWAY, zone)

    home = _launch(ctx, ec2, image, home_subnet, home_group, f"{name}-home")
    away = _launch(ctx, ec2, image, away_subnet, away_group, f"{name}-away")
    assert home_vpc != away_vpc, "both networks were given the same VPC id"

    elb.create_load_balancer(
        LoadBalancerName=name,
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 80, "InstanceProtocol": "TCP", "InstancePort": 80}],
        Subnets=[home_subnet], SecurityGroups=[home_group], Scheme="internal",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _drop() -> None:
        elb.delete_load_balancer(LoadBalancerName=name)
        _wait_for(lambda: _lb_interfaces(ec2, home_vpc, name), lambda e: e == [], 300,
                  "the load balancer interfaces to leave the VPC")

    ctx.on_cleanup(_undo(_drop, "LoadBalancerNotFound"))

    ec2.get_waiter("instance_running").wait(InstanceIds=[home, away], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    placed = {
        i["InstanceId"]: i["VpcId"]
        for r in ec2.describe_instances(InstanceIds=[home, away])["Reservations"]
        for i in r["Instances"]
    }
    assert placed == {home: home_vpc, away: away_vpc}, (
        f"the instances were placed in VPCs {sorted(placed.values())!r}, not each in the one it was launched into"
    )

    refusal = _refused(
        lambda: elb.register_instances_with_load_balancer(LoadBalancerName=name, Instances=[{"InstanceId": away}])
    )
    assert refusal == ("InvalidInstance", f"EC2 instance {away} is not in the same VPC as ELB."), (
        f"registering the instance from the other VPC answered {refusal!r}"
    )

    joined = elb.register_instances_with_load_balancer(LoadBalancerName=name, Instances=[{"InstanceId": home}])
    assert [i["InstanceId"] for i in joined["Instances"]] == [home], (
        f"registering the same-VPC instance returned {joined['Instances']!r}, not that one instance"
    )
    listed = _wait_for(lambda: _registered(elb, name), lambda r: home in r, 60,
                       "the same-VPC instance to be listed")
    assert listed == [home], f"the load balancer lists {len(listed)} instance(s), expected only the same-VPC one"

    state = ec2.describe_instances(InstanceIds=[away])["Reservations"][0]["Instances"][0]["State"]["Name"]
    assert state == "running", f"the refused instance is {state!r}, not running"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
